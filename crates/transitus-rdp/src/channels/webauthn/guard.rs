//! The structural check of every MS-RDPEWA request before a site filter, a prompt or an
//! authenticator sees it ([`RequestGuard::screen`]).
//!
//! The server chooses everything in a request, so the guard refuses what is unsafe or
//! inconsistent and hands on only what it validated:
//!
//! - at most [`MAX_REQUEST_BYTES`]; CBOR nested at most [`MAX_NESTING`] deep, definite lengths
//!   only, no duplicate map keys (checked on the bytes before decoding, for the request map and
//!   the CTAP map inside it);
//! - known commands only (`E_NOTIMPL` otherwise); WEB_AUTHN carries MakeCredential or
//!   GetAssertion and nothing else (no reset, credential management or config);
//! - the CTAP map holds its required fields with the right types (a 32-byte clientDataHash, an
//!   rp id) and is re-encoded from the validated fields alone, in CTAP2 canonical form: unknown
//!   keys are dropped, and so are `pinUvAuthParam` / `pinUvAuthProtocol`, which only the local
//!   backend can compute;
//! - the outer `rpId`, when present, is the CTAP rp id; a `clientDataJSON`, when present, hashes
//!   to the CTAP clientDataHash, has the `type` of the subcommand and an origin whose host is the
//!   rp id or ends in `.<rp id>` (no public suffix list here: the remote browser applies it);
//! - U2F-only requests are refused (`E_NOTIMPL`, CTAP1 is not supported);
//! - the timeout is clamped to 1 s .. 300 s (0 means 300 s).
//!
//! Self-contained by rule: only `ironrdp_rdpewa::pdu` and `sha2`, because the
//! `rdp_webauthn_decode` fuzz target compiles this file in by path.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use ironrdp_rdpewa::pdu::{
    CborKey, CborValue, RdpewaRequest, RpcCommand, UserVerification, decode_all,
};
use sha2::{Digest as _, Sha256};

/// The largest request the guard decodes.
pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// The deepest CBOR nesting accepted (maps and arrays). A CTAP2 request nests four levels at
/// most (map, extensions, hmac-secret, its COSE key); IronRDP's decoder stops at 32.
pub const MAX_NESTING: usize = 16;
/// The deepest JSON nesting accepted in `clientDataJSON` (its members are flat).
const MAX_JSON_NESTING: usize = 16;
/// The length of a CTAP clientDataHash (SHA-256).
pub const CLIENT_DATA_HASH_LEN: usize = 32;
/// The shortest time a ceremony may take.
pub const MIN_TIMEOUT: Duration = Duration::from_secs(1);
/// The longest time a ceremony may take; a request timeout of 0 means this.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(300);
/// The longest rp id (a DNS name is at most 253 characters).
const MAX_RP_ID: usize = 253;

/// `WEBAUTHN_CTAP_FLAG_*` request flags (MS-RDPEWA 2.2.2.1).
const FLAG_U2F: u32 = 0x0002_0000;
const FLAG_FORCE_U2F_V2: u32 = 0x0800_0000;
/// The server asks for the PIN even when the key could verify the user itself.
pub const FLAG_CLIENT_PIN_REQUIRED: u32 = 0x0010_0000;
const FLAG_UV_REQUIRED: u32 = 0x0040_0000;
const FLAG_UV_PREFERRED: u32 = 0x0080_0000;
const FLAG_UV_NOT_REQUIRED: u32 = 0x0100_0000;

/// The top-level CTAP keys the guard keeps for authenticatorMakeCredential: clientDataHash, rp,
/// user, pubKeyCredParams, excludeList, extensions, options, enterpriseAttestation.
pub const MAKE_CREDENTIAL_KEYS: &[i64] = &[1, 2, 3, 4, 5, 6, 7, 10];
/// The same for authenticatorGetAssertion: rpId, clientDataHash, allowList, extensions, options.
pub const GET_ASSERTION_KEYS: &[i64] = &[1, 2, 3, 4, 5];

/// A Windows HRESULT as MS-RDPEWA answers carry it.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hresult(pub u32);

impl Hresult {
    pub const S_OK: Self = Self(0);
    pub const E_NOTIMPL: Self = Self(0x8000_4001);
    pub const E_FAIL: Self = Self(0x8000_4005);
    pub const E_ACCESSDENIED: Self = Self(0x8007_0005);
    pub const E_INVALIDARG: Self = Self(0x8007_0057);
    /// `HRESULT_FROM_WIN32(ERROR_BUSY)`: a ceremony is already running.
    pub const E_BUSY: Self = Self(0x8007_00AA);
    /// `NTE_USER_CANCELLED`: the user declined, did not answer in time, or the server cancelled
    /// while the question was open.
    pub const NTE_USER_CANCELLED: Self = Self(0x8009_0036);
    /// `NTE_NOT_FOUND`: no authenticator is there to create the credential.
    pub const NTE_NOT_FOUND: Self = Self(0x8009_0011);

    /// The 32-bit value on the wire.
    pub fn code(self) -> u32 {
        self.0
    }
}

impl fmt::Debug for Hresult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#010x}", self.0)
    }
}

impl fmt::Display for Hresult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// What a WEB_AUTHN request asks the authenticator to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationKind {
    /// Register a new credential (a passkey) for the site.
    MakeCredential,
    /// Sign in with an existing credential.
    GetAssertion,
}

impl OperationKind {
    fn from_subcommand(subcommand: u8) -> Option<Self> {
        match subcommand {
            0x01 => Some(Self::MakeCredential),
            0x02 => Some(Self::GetAssertion),
            _ => None,
        }
    }

    /// The WEB_AUTHN subcommand byte, which is also the CTAP2 command byte.
    pub fn subcommand(self) -> u8 {
        match self {
            Self::MakeCredential => 0x01,
            Self::GetAssertion => 0x02,
        }
    }

    /// The CTAP map key of the clientDataHash.
    pub fn client_data_hash_key(self) -> i64 {
        match self {
            Self::MakeCredential => 1,
            Self::GetAssertion => 2,
        }
    }

    /// The top-level CTAP keys the guard keeps.
    pub fn known_keys(self) -> &'static [i64] {
        match self {
            Self::MakeCredential => MAKE_CREDENTIAL_KEYS,
            Self::GetAssertion => GET_ASSERTION_KEYS,
        }
    }

    /// The `type` member of the clientDataJSON that belongs to this operation.
    fn client_data_type(self) -> &'static str {
        match self {
            Self::MakeCredential => "webauthn.create",
            Self::GetAssertion => "webauthn.get",
        }
    }
}

/// How strongly the server wants the user verified (PIN or built-in biometrics).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UvRequirement {
    Required,
    Preferred,
    Discouraged,
}

/// Why the guard refused a request. Carries no request content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    TooLarge,
    TooDeep,
    /// Not well-formed CBOR, indefinite lengths, duplicate keys, trailing bytes, a wrong shape.
    Malformed,
    UnknownCommand,
    /// A WEB_AUTHN subcommand other than MakeCredential or GetAssertion.
    UnknownSubcommand,
    U2fOnly,
    MissingField(&'static str),
    InvalidField(&'static str),
    /// The outer `rpId` is not the CTAP rp id.
    RpIdMismatch,
    /// sha256(clientDataJSON) is not the CTAP clientDataHash.
    ClientDataHashMismatch,
    /// The clientDataJSON `type` does not belong to the subcommand.
    ClientDataType,
    /// The rp id is neither the clientDataJSON origin's host nor a suffix of it.
    OriginMismatch,
    /// The clientDataJSON is not a JSON object with string `type` and `origin` members.
    ClientDataMalformed,
}

impl Refusal {
    /// The answer the server gets.
    pub fn hresult(self) -> Hresult {
        match self {
            Self::UnknownCommand | Self::U2fOnly => Hresult::E_NOTIMPL,
            _ => Hresult::E_INVALIDARG,
        }
    }
}

/// A request that passed the guard.
#[derive(Debug)]
pub enum Screened {
    WebAuthn(Box<GuardedOperation>),
    ApiVersion,
    Iuvpaa,
    Cancel {
        /// `webAuthNPara.cancellationId`, when the server sent one.
        cancellation_id: Option<Vec<u8>>,
    },
    GetCredentials {
        rp_id: Option<String>,
    },
    GetAuthenticatorList,
}

impl Screened {
    /// The MS-RDPEWA command id (for logs).
    pub fn command(&self) -> u32 {
        match self {
            Self::WebAuthn(_) => RpcCommand::WebAuthn.as_u32(),
            Self::ApiVersion => RpcCommand::ApiVersion.as_u32(),
            Self::Iuvpaa => RpcCommand::Iuvpaa.as_u32(),
            Self::Cancel { .. } => RpcCommand::CancelCurOp.as_u32(),
            Self::GetCredentials { .. } => RpcCommand::GetCredentials.as_u32(),
            Self::GetAuthenticatorList => RpcCommand::GetAuthenticatorList.as_u32(),
        }
    }
}

/// A MakeCredential or GetAssertion the guard validated. `Debug` shows sizes only.
pub struct GuardedOperation {
    kind: OperationKind,
    rp_id: String,
    client_data_hash: [u8; CLIENT_DATA_HASH_LEN],
    ctap_map: Vec<u8>,
    client_data_json: Option<Vec<u8>>,
    user_verification: UvRequirement,
    flags: u32,
    timeout: Duration,
    transaction_id: Vec<u8>,
    cancellation_id: Option<Vec<u8>>,
    request: Vec<u8>,
}

impl GuardedOperation {
    pub fn kind(&self) -> OperationKind {
        self.kind
    }

    /// The CTAP rp id (consistent with the outer `rpId` and the clientDataJSON origin).
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    pub fn client_data_hash(&self) -> &[u8; CLIENT_DATA_HASH_LEN] {
        &self.client_data_hash
    }

    /// The CTAP parameter map re-encoded from the validated fields (canonical CBOR, without the
    /// command byte). What a backend talking CTAP2 sends.
    pub fn ctap_map(&self) -> &[u8] {
        &self.ctap_map
    }

    /// The CTAP2 command: the command byte, then [`ctap_map`](Self::ctap_map).
    pub fn ctap_command(&self) -> Vec<u8> {
        let mut command = Vec::with_capacity(1 + self.ctap_map.len());
        command.push(self.kind.subcommand());
        command.extend_from_slice(&self.ctap_map);
        command
    }

    /// The clientDataJSON, when the server sent it (hosts with WebAuthn API version 9+).
    pub fn client_data_json(&self) -> Option<&[u8]> {
        self.client_data_json.as_deref()
    }

    pub fn user_verification(&self) -> UvRequirement {
        self.user_verification
    }

    /// The server asks for the PIN even when the key could verify the user itself.
    pub fn pin_required(&self) -> bool {
        self.flags & FLAG_CLIENT_PIN_REQUIRED != 0
    }

    /// The request flags as sent (`WEBAUTHN_CTAP_FLAG_*`).
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// The clamped ceremony timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn transaction_id(&self) -> &[u8] {
        &self.transaction_id
    }

    /// The id a later CANCEL_CUR_OP names this operation by.
    pub fn cancellation_id(&self) -> Option<&[u8]> {
        self.cancellation_id.as_deref()
    }

    /// The request exactly as the server sent it, for a backend that must hand it to the
    /// platform untouched (webauthn.dll's channel plugin serves hash-only hosts only that way).
    /// Every other backend uses [`ctap_map`](Self::ctap_map).
    pub fn original_request(&self) -> &[u8] {
        &self.request
    }
}

impl fmt::Debug for GuardedOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedOperation")
            .field("kind", &self.kind)
            .field("ctap_map_bytes", &self.ctap_map.len())
            .field(
                "client_data_json_bytes",
                &self.client_data_json.as_ref().map(Vec::len),
            )
            .field("user_verification", &self.user_verification)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// Screens MS-RDPEWA requests (see the module docs).
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestGuard;

impl RequestGuard {
    /// Validates one request as the server sent it.
    pub fn screen(&self, request: &[u8]) -> Result<Screened, Refusal> {
        if request.len() > MAX_REQUEST_BYTES {
            return Err(Refusal::TooLarge);
        }
        scan(request)?;
        let map = decode_all(request)
            .and_then(CborValue::into_map)
            .map_err(|_| Refusal::Malformed)?;
        let command = map
            .get(&CborKey::text("command"))
            .ok_or(Refusal::MissingField("command"))?
            .as_u32()
            .map_err(|_| Refusal::InvalidField("command"))?;
        let command = RpcCommand::from_u32(command).ok_or(Refusal::UnknownCommand)?;
        let decoded = RdpewaRequest::decode(request).map_err(|_| Refusal::Malformed)?;
        Ok(match command {
            RpcCommand::WebAuthn => Screened::WebAuthn(Box::new(web_authn(request, decoded)?)),
            RpcCommand::ApiVersion => Screened::ApiVersion,
            RpcCommand::Iuvpaa => Screened::Iuvpaa,
            RpcCommand::CancelCurOp => Screened::Cancel {
                cancellation_id: decoded.webauthn_para.and_then(|para| para.cancellation_id),
            },
            RpcCommand::GetCredentials => Screened::GetCredentials {
                rp_id: decoded.rp_id,
            },
            RpcCommand::GetAuthenticatorList => Screened::GetAuthenticatorList,
        })
    }
}

fn web_authn(request: &[u8], decoded: RdpewaRequest) -> Result<GuardedOperation, Refusal> {
    let (&subcommand, ctap) = decoded
        .request_body
        .split_first()
        .ok_or(Refusal::MissingField("request"))?;
    let kind = OperationKind::from_subcommand(subcommand).ok_or(Refusal::UnknownSubcommand)?;
    if decoded.flags & (FLAG_U2F | FLAG_FORCE_U2F_V2) != 0 {
        return Err(Refusal::U2fOnly);
    }
    scan(ctap)?;
    let map = decode_all(ctap)
        .and_then(CborValue::into_map)
        .map_err(|_| Refusal::Malformed)?;
    let validated = Ctap::validate(kind, &map)?;
    if decoded
        .rp_id
        .as_ref()
        .is_some_and(|outer| *outer != validated.rp_id)
    {
        return Err(Refusal::RpIdMismatch);
    }
    if let Some(json) = &decoded.client_data_json {
        check_client_data(kind, json, &validated.rp_id, &validated.client_data_hash)?;
    }
    let para = decoded.webauthn_para.unwrap_or_default();
    let user_verification = if decoded.flags & FLAG_UV_REQUIRED != 0 {
        UvRequirement::Required
    } else if decoded.flags & FLAG_UV_PREFERRED != 0 {
        UvRequirement::Preferred
    } else if decoded.flags & FLAG_UV_NOT_REQUIRED != 0 {
        UvRequirement::Discouraged
    } else {
        match para.user_verification {
            UserVerification::Required => UvRequirement::Required,
            UserVerification::Discouraged => UvRequirement::Discouraged,
            UserVerification::Preferred | UserVerification::Any => UvRequirement::Preferred,
        }
    };
    Ok(GuardedOperation {
        kind,
        rp_id: validated.rp_id,
        client_data_hash: validated.client_data_hash,
        ctap_map: validated.encoded,
        client_data_json: decoded.client_data_json,
        user_verification,
        flags: decoded.flags,
        timeout: clamp_timeout(decoded.timeout_ms),
        transaction_id: decoded.transaction_id,
        cancellation_id: para.cancellation_id,
        request: request.to_vec(),
    })
}

/// The request timeout within [`MIN_TIMEOUT`] .. [`MAX_TIMEOUT`]; 0 means the longest.
pub fn clamp_timeout(timeout_ms: u32) -> Duration {
    if timeout_ms == 0 {
        return MAX_TIMEOUT;
    }
    Duration::from_millis(u64::from(timeout_ms)).clamp(MIN_TIMEOUT, MAX_TIMEOUT)
}

// ---- CBOR structure scan ----

/// A map key as far as duplicates go: the same integer is the same key however it is encoded.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum KeyId<'a> {
    Unsigned(u64),
    Negative(u64),
    Text(&'a [u8]),
}

/// One open array or map: the items still to come (keys and values for a map).
struct Level<'a> {
    remaining: u64,
    map: bool,
    keys: BTreeSet<KeyId<'a>>,
}

impl Level<'_> {
    fn expects_key(&self) -> bool {
        self.map && self.remaining.is_multiple_of(2)
    }
}

/// Checks one CBOR item spanning `data` without decoding it: well-formed heads, definite lengths,
/// no tags, nesting within [`MAX_NESTING`], text or integer map keys without duplicates, no
/// trailing bytes. Linear in the input; IronRDP's decoder only runs on what passed.
fn scan(data: &[u8]) -> Result<(), Refusal> {
    let mut stack: Vec<Level<'_>> = Vec::new();
    let mut pos = 0;
    loop {
        let expects_key = stack.last().is_some_and(Level::expects_key);
        let (major, argument) = head(data, &mut pos)?;
        // The payload of a byte or text string, without its head.
        let mut payload: &[u8] = &[];
        match major {
            0 | 1 => {}
            2 | 3 => {
                let len = usize::try_from(argument).map_err(|_| Refusal::Malformed)?;
                let end = pos
                    .checked_add(len)
                    .filter(|end| *end <= data.len())
                    .ok_or(Refusal::Malformed)?;
                payload = &data[pos..end];
                pos = end;
            }
            4 | 5 => {
                if expects_key {
                    return Err(Refusal::Malformed);
                }
                if stack.len() >= MAX_NESTING {
                    return Err(Refusal::TooDeep);
                }
                let items = if major == 5 {
                    argument.checked_mul(2).ok_or(Refusal::Malformed)?
                } else {
                    argument
                };
                if items > 0 {
                    stack.push(Level {
                        remaining: items,
                        map: major == 5,
                        keys: BTreeSet::new(),
                    });
                    continue;
                }
            }
            7 => {
                if expects_key {
                    return Err(Refusal::Malformed);
                }
            }
            _ => return Err(Refusal::Malformed),
        }
        if expects_key {
            let key = match major {
                0 => KeyId::Unsigned(argument),
                1 => KeyId::Negative(argument),
                // Compared without the head: a longer length encoding is still the same key.
                3 => KeyId::Text(payload),
                _ => return Err(Refusal::Malformed),
            };
            let level = stack.last_mut().ok_or(Refusal::Malformed)?;
            if !level.keys.insert(key) {
                return Err(Refusal::Malformed);
            }
        }
        if complete(&mut stack) {
            break;
        }
    }
    if pos == data.len() {
        Ok(())
    } else {
        Err(Refusal::Malformed)
    }
}

/// Counts one finished item against the open containers, closing those it fills; true when the
/// top-level item is finished.
fn complete(stack: &mut Vec<Level<'_>>) -> bool {
    while let Some(level) = stack.last_mut() {
        level.remaining -= 1;
        if level.remaining > 0 {
            return false;
        }
        stack.pop();
    }
    true
}

/// Reads an item head: the major type and its argument (a length, a count, an integer, or the
/// skipped payload of a simple value or float).
fn head(data: &[u8], pos: &mut usize) -> Result<(u8, u64), Refusal> {
    let initial = *data.get(*pos).ok_or(Refusal::Malformed)?;
    *pos += 1;
    let major = initial >> 5;
    let additional = initial & 0x1f;
    let width = match additional {
        0..=23 => return Ok((major, u64::from(additional))),
        24 => 1,
        25 => 2,
        26 => 4,
        27 => 8,
        _ => return Err(Refusal::Malformed),
    };
    let bytes = data.get(*pos..*pos + width).ok_or(Refusal::Malformed)?;
    *pos += width;
    let argument = bytes
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    Ok((major, argument))
}

// ---- CTAP map ----

/// The validated CTAP map of one request.
struct Ctap {
    rp_id: String,
    client_data_hash: [u8; CLIENT_DATA_HASH_LEN],
    encoded: Vec<u8>,
}

impl Ctap {
    fn validate(kind: OperationKind, map: &BTreeMap<CborKey, CborValue>) -> Result<Self, Refusal> {
        let field = |key: i64| map.get(&CborKey::Int(key));
        let mut kept: BTreeMap<CborKey, CborValue> = BTreeMap::new();
        let hash_key = kind.client_data_hash_key();
        let hash = field(hash_key).ok_or(Refusal::MissingField("clientDataHash"))?;
        let client_data_hash: [u8; CLIENT_DATA_HASH_LEN] = match hash {
            CborValue::Bytes(bytes) => bytes
                .as_slice()
                .try_into()
                .map_err(|_| Refusal::InvalidField("clientDataHash"))?,
            _ => return Err(Refusal::InvalidField("clientDataHash")),
        };
        kept.insert(CborKey::Int(hash_key), hash.clone());
        let rp_id = match kind {
            OperationKind::MakeCredential => {
                let rp = field(2).ok_or(Refusal::MissingField("rp"))?;
                let (rp, rp_id) = relying_party(rp)?;
                kept.insert(CborKey::Int(2), rp);
                let user = field(3).ok_or(Refusal::MissingField("user"))?;
                kept.insert(CborKey::Int(3), user_entity(user)?);
                let params = field(4).ok_or(Refusal::MissingField("pubKeyCredParams"))?;
                kept.insert(CborKey::Int(4), credential_params(params)?);
                if let Some(list) = field(5) {
                    kept.insert(CborKey::Int(5), descriptors(list, "excludeList")?);
                }
                if let Some(extensions) = field(6) {
                    kept.insert(CborKey::Int(6), extensions_map(extensions)?);
                }
                if let Some(options) = field(7) {
                    kept.insert(CborKey::Int(7), options_map(options, &["rk", "up", "uv"])?);
                }
                if let Some(attestation) = field(10) {
                    match attestation {
                        CborValue::Unsigned(1 | 2) => {
                            kept.insert(CborKey::Int(10), attestation.clone());
                        }
                        _ => return Err(Refusal::InvalidField("enterpriseAttestation")),
                    }
                }
                rp_id
            }
            OperationKind::GetAssertion => {
                let rp_id = match field(1).ok_or(Refusal::MissingField("rpId"))? {
                    CborValue::Text(rp_id) => rp_id_text(rp_id)?,
                    _ => return Err(Refusal::InvalidField("rpId")),
                };
                kept.insert(CborKey::Int(1), CborValue::Text(rp_id.clone()));
                if let Some(list) = field(3) {
                    kept.insert(CborKey::Int(3), descriptors(list, "allowList")?);
                }
                if let Some(extensions) = field(4) {
                    kept.insert(CborKey::Int(4), extensions_map(extensions)?);
                }
                if let Some(options) = field(5) {
                    kept.insert(CborKey::Int(5), options_map(options, &["up", "uv"])?);
                }
                rp_id
            }
        };
        let mut encoded = Vec::new();
        encode_canonical(&CborValue::Map(kept), &mut encoded);
        Ok(Self {
            rp_id,
            client_data_hash,
            encoded,
        })
    }
}

fn rp_id_text(rp_id: &str) -> Result<String, Refusal> {
    if rp_id.is_empty() || rp_id.len() > MAX_RP_ID || rp_id.chars().any(char::is_control) {
        return Err(Refusal::InvalidField("rpId"));
    }
    Ok(rp_id.to_owned())
}

fn text_map(value: &CborValue, name: &'static str) -> Result<BTreeMap<String, CborValue>, Refusal> {
    let CborValue::Map(map) = value else {
        return Err(Refusal::InvalidField(name));
    };
    map.iter()
        .map(|(key, value)| match key {
            CborKey::Text(key) => Ok((key.clone(), value.clone())),
            CborKey::Int(_) => Err(Refusal::InvalidField(name)),
        })
        .collect()
}

/// Keeps the named members of a text-keyed map, each checked by `accept`.
fn members(
    map: &BTreeMap<String, CborValue>,
    names: &[&str],
    name: &'static str,
    accept: fn(&CborValue) -> bool,
) -> Result<BTreeMap<CborKey, CborValue>, Refusal> {
    let mut kept = BTreeMap::new();
    for member in names {
        if let Some(value) = map.get(*member) {
            if !accept(value) {
                return Err(Refusal::InvalidField(name));
            }
            kept.insert(CborKey::text(*member), value.clone());
        }
    }
    Ok(kept)
}

fn is_text(value: &CborValue) -> bool {
    matches!(value, CborValue::Text(_))
}

fn is_int(value: &CborValue) -> bool {
    matches!(value, CborValue::Unsigned(_) | CborValue::Negative(_))
}

/// `rp` of MakeCredential: `id` (required), `name`, `icon`.
fn relying_party(value: &CborValue) -> Result<(CborValue, String), Refusal> {
    let map = text_map(value, "rp")?;
    let rp_id = match map.get("id") {
        Some(CborValue::Text(id)) => rp_id_text(id)?,
        Some(_) => return Err(Refusal::InvalidField("rp")),
        None => return Err(Refusal::MissingField("rp.id")),
    };
    let kept = members(&map, &["id", "name", "icon"], "rp", is_text)?;
    Ok((CborValue::Map(kept), rp_id))
}

/// `user` of MakeCredential: `id` (1 to 64 bytes, required), `name`, `displayName`, `icon`.
fn user_entity(value: &CborValue) -> Result<CborValue, Refusal> {
    let map = text_map(value, "user")?;
    match map.get("id") {
        Some(CborValue::Bytes(id)) if (1..=64).contains(&id.len()) => {}
        Some(_) => return Err(Refusal::InvalidField("user")),
        None => return Err(Refusal::MissingField("user.id")),
    }
    let mut kept = members(&map, &["name", "displayName", "icon"], "user", is_text)?;
    if let Some(id) = map.get("id") {
        kept.insert(CborKey::text("id"), id.clone());
    }
    Ok(CborValue::Map(kept))
}

/// `pubKeyCredParams`: an array of `{alg: int, type: text}`.
fn credential_params(value: &CborValue) -> Result<CborValue, Refusal> {
    let CborValue::Array(items) = value else {
        return Err(Refusal::InvalidField("pubKeyCredParams"));
    };
    let params = items
        .iter()
        .map(|item| {
            let map = text_map(item, "pubKeyCredParams")?;
            match (map.get("alg"), map.get("type")) {
                (Some(alg), Some(kind)) if is_int(alg) && is_text(kind) => {}
                _ => return Err(Refusal::InvalidField("pubKeyCredParams")),
            }
            members(&map, &["alg", "type"], "pubKeyCredParams", |_| true).map(CborValue::Map)
        })
        .collect::<Result<_, _>>()?;
    Ok(CborValue::Array(params))
}

/// `excludeList` / `allowList`: an array of `{type: text, id: bytes, transports: [text]}`.
fn descriptors(value: &CborValue, name: &'static str) -> Result<CborValue, Refusal> {
    let CborValue::Array(items) = value else {
        return Err(Refusal::InvalidField(name));
    };
    let list = items
        .iter()
        .map(|item| {
            let map = text_map(item, name)?;
            match (map.get("type"), map.get("id")) {
                (Some(CborValue::Text(_)), Some(CborValue::Bytes(_))) => {}
                _ => return Err(Refusal::InvalidField(name)),
            }
            if let Some(transports) = map.get("transports") {
                match transports {
                    CborValue::Array(transports) if transports.iter().all(is_text) => {}
                    _ => return Err(Refusal::InvalidField(name)),
                }
            }
            members(&map, &["type", "id", "transports"], name, |_| true).map(CborValue::Map)
        })
        .collect::<Result<_, _>>()?;
    Ok(CborValue::Array(list))
}

/// `extensions`: text keys; values of the CTAP data model only (no floats or other simple
/// values).
fn extensions_map(value: &CborValue) -> Result<CborValue, Refusal> {
    let map = text_map(value, "extensions")?;
    if !map.values().all(plain) {
        return Err(Refusal::InvalidField("extensions"));
    }
    Ok(CborValue::Map(
        map.into_iter()
            .map(|(key, value)| (CborKey::Text(key), value))
            .collect(),
    ))
}

fn plain(value: &CborValue) -> bool {
    match value {
        CborValue::Unsigned(_)
        | CborValue::Negative(_)
        | CborValue::Bytes(_)
        | CborValue::Text(_)
        | CborValue::Bool(_)
        | CborValue::Null => true,
        CborValue::Array(items) => items.iter().all(plain),
        CborValue::Map(map) => map.values().all(plain),
        CborValue::Simple(_) | CborValue::Float(_) | CborValue::Raw(_) => false,
    }
}

/// `options`: the named booleans; others are dropped.
fn options_map(value: &CborValue, names: &[&str]) -> Result<CborValue, Refusal> {
    let map = text_map(value, "options")?;
    members(&map, names, "options", |value| {
        matches!(value, CborValue::Bool(_))
    })
    .map(CborValue::Map)
}

// ---- CTAP2 canonical CBOR (CTAP 2.1, 8. Message Encoding) ----

fn encode_head(out: &mut Vec<u8>, major: u8, argument: u64) {
    let major = major << 5;
    match argument {
        0..=23 => out.push(major | u8::try_from(argument).unwrap_or_default()),
        24..=0xff => {
            out.push(major | 24);
            out.push(u8::try_from(argument).unwrap_or_default());
        }
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend_from_slice(&u16::try_from(argument).unwrap_or_default().to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(major | 26);
            out.extend_from_slice(&u32::try_from(argument).unwrap_or_default().to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend_from_slice(&argument.to_be_bytes());
        }
    }
}

fn encode_len(out: &mut Vec<u8>, major: u8, len: usize) {
    encode_head(out, major, u64::try_from(len).unwrap_or(u64::MAX));
}

fn encode_key(key: &CborKey) -> Vec<u8> {
    let mut out = Vec::new();
    match key {
        CborKey::Text(text) => encode_canonical(&CborValue::Text(text.clone()), &mut out),
        CborKey::Int(n) => match u64::try_from(*n) {
            Ok(n) => encode_head(&mut out, 0, n),
            // -1 - n for a negative n is its bitwise complement, which is non-negative.
            Err(_) => encode_head(&mut out, 1, u64::try_from(!*n).unwrap_or_default()),
        },
    }
    out
}

/// `value` in CTAP2 canonical CBOR, for a backend that adds its own keys to the guard's map.
pub fn encode_ctap(value: &CborValue) -> Vec<u8> {
    let mut out = Vec::new();
    encode_canonical(value, &mut out);
    out
}

/// Encodes `value` with the shortest heads and every map's keys sorted by major type, then
/// length, then bytes, as CTAP2 authenticators require.
fn encode_canonical(value: &CborValue, out: &mut Vec<u8>) {
    match value {
        CborValue::Unsigned(n) => encode_head(out, 0, *n),
        CborValue::Negative(n) => encode_head(out, 1, u64::try_from(!*n).unwrap_or_default()),
        CborValue::Bytes(bytes) => {
            encode_len(out, 2, bytes.len());
            out.extend_from_slice(bytes);
        }
        CborValue::Text(text) => {
            encode_len(out, 3, text.len());
            out.extend_from_slice(text.as_bytes());
        }
        CborValue::Array(items) => {
            encode_len(out, 4, items.len());
            for item in items {
                encode_canonical(item, out);
            }
        }
        CborValue::Map(map) => {
            let mut entries: Vec<(Vec<u8>, &CborValue)> = map
                .iter()
                .map(|(key, value)| (encode_key(key), value))
                .collect();
            entries.sort_by(|(a, _), (b, _)| {
                (a.first().map(|byte| byte >> 5), a.len(), a.as_slice()).cmp(&(
                    b.first().map(|byte| byte >> 5),
                    b.len(),
                    b.as_slice(),
                ))
            });
            encode_len(out, 5, entries.len());
            for (key, value) in entries {
                out.extend_from_slice(&key);
                encode_canonical(value, out);
            }
        }
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Null => out.push(0xf6),
        CborValue::Simple(n) if *n < 24 => out.push(0xe0 | n),
        CborValue::Simple(n) => out.extend_from_slice(&[0xf8, *n]),
        CborValue::Float(float) => {
            out.push(0xfb);
            out.extend_from_slice(&float.to_bits().to_be_bytes());
        }
        CborValue::Raw(bytes) => out.extend_from_slice(bytes),
    }
}

// ---- clientDataJSON ----

fn check_client_data(
    kind: OperationKind,
    json: &[u8],
    rp_id: &str,
    client_data_hash: &[u8; CLIENT_DATA_HASH_LEN],
) -> Result<(), Refusal> {
    if Sha256::digest(json).as_slice() != client_data_hash.as_slice() {
        return Err(Refusal::ClientDataHashMismatch);
    }
    let fields = client_data::parse(json).ok_or(Refusal::ClientDataMalformed)?;
    if fields.kind != kind.client_data_type() {
        return Err(Refusal::ClientDataType);
    }
    let host = origin_host(&fields.origin).ok_or(Refusal::OriginMismatch)?;
    if rp_id_covers(rp_id, &host) {
        Ok(())
    } else {
        Err(Refusal::OriginMismatch)
    }
}

/// The lower-cased host of a serialised `https://` or `http://` origin (no path, no user info).
fn origin_host(origin: &str) -> Option<String> {
    let rest = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))?;
    if rest.contains(['/', '?', '#', '@']) {
        return None;
    }
    // An IPv6 literal keeps its brackets; the port follows the host.
    let host_end = if rest.starts_with('[') {
        rest.find(']')? + 1
    } else {
        rest.find(':').unwrap_or(rest.len())
    };
    let (host, port) = rest.split_at(host_end);
    if !port.is_empty() {
        let digits = port.strip_prefix(':')?;
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
    }
    if host.is_empty() {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Whether `rp_id` is `host` or a parent domain of it (`example.com` covers `login.example.com`,
/// never `evilexample.com`, a single label or an IP address).
fn rp_id_covers(rp_id: &str, host: &str) -> bool {
    let rp_id = rp_id.to_ascii_lowercase();
    if rp_id == host {
        return true;
    }
    let is_ip = host.starts_with('[')
        || host
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.');
    !is_ip
        && rp_id.contains('.')
        && !rp_id.starts_with('.')
        && host
            .strip_suffix(rp_id.as_str())
            .is_some_and(|label| label.len() > 1 && label.ends_with('.'))
}

/// A strict reader for the two members the guard needs. Any JSON syntax error, a nesting past
/// [`MAX_JSON_NESTING`], a non-string or repeated `type` / `origin`, or a missing one fails.
mod client_data {
    use super::MAX_JSON_NESTING;

    pub(super) struct Fields {
        pub(super) kind: String,
        pub(super) origin: String,
    }

    pub(super) fn parse(json: &[u8]) -> Option<Fields> {
        let text = std::str::from_utf8(json).ok()?;
        let mut reader = Reader {
            bytes: text.as_bytes(),
            pos: 0,
        };
        let mut kind = None;
        let mut origin = None;
        reader.space();
        reader.expect(b'{')?;
        reader.space();
        if !reader.eat(b'}') {
            loop {
                reader.space();
                let key = reader.string()?;
                reader.space();
                reader.expect(b':')?;
                reader.space();
                let slot = match key.as_str() {
                    "type" => Some(&mut kind),
                    "origin" => Some(&mut origin),
                    _ => None,
                };
                match slot {
                    Some(slot) => {
                        if slot.is_some() {
                            return None;
                        }
                        *slot = Some(reader.string()?);
                    }
                    None => reader.value(1)?,
                }
                reader.space();
                if reader.eat(b'}') {
                    break;
                }
                reader.expect(b',')?;
            }
        }
        reader.space();
        if reader.pos != reader.bytes.len() {
            return None;
        }
        Some(Fields {
            kind: kind?,
            origin: origin?,
        })
    }

    struct Reader<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl Reader<'_> {
        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }

        fn eat(&mut self, byte: u8) -> bool {
            let found = self.peek() == Some(byte);
            if found {
                self.pos += 1;
            }
            found
        }

        fn expect(&mut self, byte: u8) -> Option<()> {
            self.eat(byte).then_some(())
        }

        fn space(&mut self) {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                self.pos += 1;
            }
        }

        fn literal(&mut self, word: &[u8]) -> Option<()> {
            let end = self.pos.checked_add(word.len())?;
            (self.bytes.get(self.pos..end)? == word).then(|| self.pos = end)
        }

        fn digits(&mut self) -> usize {
            let start = self.pos;
            while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                self.pos += 1;
            }
            self.pos - start
        }

        fn number(&mut self) -> Option<()> {
            self.eat(b'-');
            if !self.eat(b'0') && self.digits() == 0 {
                return None;
            }
            if self.eat(b'.') && self.digits() == 0 {
                return None;
            }
            if self.eat(b'e') || self.eat(b'E') {
                if !self.eat(b'+') {
                    self.eat(b'-');
                }
                if self.digits() == 0 {
                    return None;
                }
            }
            Some(())
        }

        fn hex4(&mut self) -> Option<u32> {
            let end = self.pos.checked_add(4)?;
            let digits = std::str::from_utf8(self.bytes.get(self.pos..end)?).ok()?;
            if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            self.pos = end;
            u32::from_str_radix(digits, 16).ok()
        }

        fn string(&mut self) -> Option<String> {
            self.expect(b'"')?;
            let mut out = Vec::new();
            loop {
                let byte = self.peek()?;
                self.pos += 1;
                match byte {
                    b'"' => return String::from_utf8(out).ok(),
                    b'\\' => {
                        let escaped = self.peek()?;
                        self.pos += 1;
                        let unescaped = match escaped {
                            b'"' => '"',
                            b'\\' => '\\',
                            b'/' => '/',
                            b'b' => '\u{8}',
                            b'f' => '\u{c}',
                            b'n' => '\n',
                            b'r' => '\r',
                            b't' => '\t',
                            b'u' => {
                                let unit = self.hex4()?;
                                let code = if (0xD800..0xDC00).contains(&unit) {
                                    self.expect(b'\\')?;
                                    self.expect(b'u')?;
                                    let low = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&low) {
                                        return None;
                                    }
                                    0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                                } else {
                                    unit
                                };
                                char::from_u32(code)?
                            }
                            _ => return None,
                        };
                        let mut buffer = [0; 4];
                        out.extend_from_slice(unescaped.encode_utf8(&mut buffer).as_bytes());
                    }
                    0x00..=0x1f => return None,
                    _ => out.push(byte),
                }
            }
        }

        fn value(&mut self, depth: usize) -> Option<()> {
            match self.peek()? {
                b'"' => self.string().map(drop),
                b't' => self.literal(b"true"),
                b'f' => self.literal(b"false"),
                b'n' => self.literal(b"null"),
                b'{' | b'[' if depth >= MAX_JSON_NESTING => None,
                b'{' => {
                    self.pos += 1;
                    self.space();
                    if self.eat(b'}') {
                        return Some(());
                    }
                    loop {
                        self.space();
                        self.string()?;
                        self.space();
                        self.expect(b':')?;
                        self.space();
                        self.value(depth + 1)?;
                        self.space();
                        if self.eat(b'}') {
                            return Some(());
                        }
                        self.expect(b',')?;
                    }
                }
                b'[' => {
                    self.pos += 1;
                    self.space();
                    if self.eat(b']') {
                        return Some(());
                    }
                    loop {
                        self.space();
                        self.value(depth + 1)?;
                        self.space();
                        if self.eat(b']') {
                            return Some(());
                        }
                        self.expect(b',')?;
                    }
                }
                _ => self.number(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(open: u8, depth: usize) -> Vec<u8> {
        let mut data = vec![open; depth];
        data.push(0x00);
        data
    }

    #[test]
    fn the_scan_bounds_nesting_and_refuses_what_the_decoder_would_trip_on() {
        assert_eq!(scan(&nested(0x81, MAX_NESTING)), Ok(()));
        assert_eq!(scan(&nested(0x81, MAX_NESTING + 1)), Err(Refusal::TooDeep));
        // An empty container counts as a level too.
        let mut empty = vec![0x81; MAX_NESTING];
        empty.push(0x80);
        assert_eq!(scan(&empty), Err(Refusal::TooDeep));
        for malformed in [
            &[][..],
            &[0x9f, 0x00, 0xff],       // indefinite array
            &[0xc0, 0x00],             // tag
            &[0x82, 0x00],             // missing item
            &[0x00, 0x00],             // trailing byte
            &[0x5a, 0xff, 0xff, 0xff], // truncated length
            &[0xa1, 0x81, 0x00, 0x00], // array as a key
            &[0xa1, 0xf5, 0x00],       // bool as a key
            &[0x1c],                   // reserved additional info
        ] {
            assert_eq!(scan(malformed), Err(Refusal::Malformed), "{malformed:02x?}");
        }
        // A map count whose doubled item count overflows.
        let mut huge = vec![0xbb];
        huge.extend_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(scan(&huge), Err(Refusal::Malformed));
    }

    #[test]
    fn duplicate_map_keys_are_refused_however_they_are_encoded() {
        assert_eq!(scan(&[0xa2, 0x01, 0x00, 0x02, 0x00]), Ok(()));
        assert_eq!(
            scan(&[0xa2, 0x01, 0x00, 0x01, 0x00]),
            Err(Refusal::Malformed)
        );
        // 1 and 1 in a one-byte argument.
        assert_eq!(
            scan(&[0xa2, 0x01, 0x00, 0x18, 0x01, 0x00]),
            Err(Refusal::Malformed)
        );
        assert_eq!(
            scan(&[0xa2, 0x61, b'a', 0x00, 0x78, 0x01, b'a', 0x00]),
            Err(Refusal::Malformed)
        );
        // The same key in different maps is fine; 1 and -2 differ.
        assert_eq!(scan(&[0xa2, 0x01, 0xa1, 0x01, 0x00, 0x21, 0x00]), Ok(()));
    }

    #[test]
    fn canonical_encoding_sorts_by_major_type_then_length_then_bytes() {
        let map = CborValue::Map(BTreeMap::from([
            (CborKey::text("displayName"), CborValue::Null),
            (CborKey::text("id"), CborValue::Null),
            (CborKey::text("name"), CborValue::Null),
            (CborKey::Int(-1), CborValue::Null),
            (CborKey::Int(3), CborValue::Null),
            (CborKey::Int(1000), CborValue::Null),
        ]));
        let mut out = Vec::new();
        encode_canonical(&map, &mut out);
        let mut expected = vec![0xa6, 0x03, 0xf6, 0x19, 0x03, 0xe8, 0xf6, 0x20, 0xf6];
        expected.extend_from_slice(&[0x62, b'i', b'd', 0xf6]);
        expected.extend_from_slice(&[0x64, b'n', b'a', b'm', b'e', 0xf6]);
        expected.push(0x6b);
        expected.extend_from_slice(b"displayName");
        expected.push(0xf6);
        assert_eq!(out, expected);
    }

    #[test]
    fn the_timeout_is_clamped() {
        assert_eq!(clamp_timeout(0), MAX_TIMEOUT);
        assert_eq!(clamp_timeout(500), MIN_TIMEOUT);
        assert_eq!(clamp_timeout(60_000), Duration::from_secs(60));
        assert_eq!(clamp_timeout(600_000), MAX_TIMEOUT);
    }

    #[test]
    fn origins_give_their_host() {
        assert_eq!(
            origin_host("https://Login.Example.com").as_deref(),
            Some("login.example.com")
        );
        assert_eq!(
            origin_host("https://login.example.com:8443").as_deref(),
            Some("login.example.com")
        );
        assert_eq!(
            origin_host("http://localhost:3000").as_deref(),
            Some("localhost")
        );
        assert_eq!(origin_host("https://[::1]:8443").as_deref(), Some("[::1]"));
        for bad in [
            "login.example.com",
            "ftp://login.example.com",
            "https://",
            "https://a.example/path",
            "https://user@a.example",
            "https://a.example:",
            "https://a.example:80x",
            "https://[::1",
            "https://[::1]x",
        ] {
            assert_eq!(origin_host(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_rp_id_covers_its_host_and_its_subdomains_only() {
        assert!(rp_id_covers("login.example.com", "login.example.com"));
        assert!(rp_id_covers("example.com", "login.example.com"));
        assert!(rp_id_covers("Example.COM", "login.example.com"));
        assert!(!rp_id_covers("evil.example", "login.example.com"));
        assert!(!rp_id_covers("example.com", "evilexample.com"));
        assert!(!rp_id_covers("com", "login.example.com"));
        assert!(!rp_id_covers(".example.com", "login.example.com"));
        assert!(!rp_id_covers("0.1", "10.0.0.1"));
        assert!(rp_id_covers("10.0.0.1", "10.0.0.1"));
        assert!(!rp_id_covers("login.example.com", "example.com"));
    }

    #[test]
    fn client_data_members_are_read_strictly() {
        let fields = client_data::parse(
            br#"{"type":"webauthn.get","challenge":"YQ","origin":"https:\/\/a.example","crossOrigin":false,"x":[1,-2.5e3,{"y":null}]}"#,
        )
        .expect("valid");
        assert_eq!(
            (fields.kind.as_str(), fields.origin.as_str()),
            ("webauthn.get", "https://a.example")
        );
        let escaped = client_data::parse(
            br#" { "origin" : "https://a.example" , "type" : "webauthn.create" } "#,
        )
        .expect("escapes");
        assert_eq!(escaped.kind, "webauthn.create");
        for bad in [
            &br#"{"type":"webauthn.get"}"#[..],
            br#"{"type":"webauthn.get","origin":"https://a","type":"webauthn.create"}"#,
            br#"{"type":1,"origin":"https://a"}"#,
            br#"{"type":"webauthn.get","origin":"https://a",}"#,
            br#"{"type":"webauthn.get","origin":"https://a"} x"#,
            br#"{"type":"webauthn.get","origin":"https://a","n":01}"#,
            br#"{"type":"webauthn.get","origin":"https://a","s":"\ud800"}"#,
            b"{\"type\":\"webauthn.get\",\"origin\":\"https://a\n\"}",
            br#"["type"]"#,
        ] {
            assert!(
                client_data::parse(bad).is_none(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        let nested = |levels: usize| {
            let mut json = br#"{"type":"webauthn.get","origin":"https://a","d":"#.to_vec();
            json.extend(std::iter::repeat_n(b'[', levels));
            json.extend(std::iter::repeat_n(b']', levels));
            json.push(b'}');
            json
        };
        assert!(client_data::parse(&nested(MAX_JSON_NESTING - 1)).is_some());
        assert!(
            client_data::parse(&nested(MAX_JSON_NESTING)).is_none(),
            "too deep"
        );
    }
}
