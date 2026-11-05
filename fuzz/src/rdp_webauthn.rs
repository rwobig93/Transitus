//! `rdp_webauthn_decode` target: the MS-RDPEWA requests an RDP server sends on
//! `WebAuthN_Channel`, through the request guard of transitus-rdp
//! (`channels/webauthn/guard.rs`, compiled in as [`guard`]). The input is one whole request (the
//! DVC message payload).
//!
//! Invariants asserted (a failure is a defect in `guard.rs`, never in the harness):
//!
//! - nothing panics; screening twice gives the same verdict;
//! - a refusal answers `E_NOTIMPL` or `E_INVALIDARG`, and an input over `MAX_REQUEST_BYTES` is
//!   refused as too large;
//! - an approved WEB_AUTHN is MakeCredential or GetAssertion; its re-encoded CTAP map decodes
//!   again, holds only the keys the guard knows and the 32-byte clientDataHash under the key of
//!   its subcommand; a clientDataJSON hashes to that clientDataHash; the timeout is within
//!   bounds;
//! - the re-encoded map is a fixed point: the request rebuilt from the approved fields passes
//!   the guard again with the same map.
//!
//! Seeds in `fuzz/corpus/rdp_webauthn_decode/` come from `seeds_protocols.rs` (the spec's example
//! requests). `fuzz/regressions/rdp_webauthn_decode/deep_nesting` is a deeply nested array past
//! the size limit; its replay test below fails if the guard's size or depth check goes.

use std::collections::BTreeMap;

use ironrdp_rdpewa::pdu::{
    CborKey, CborValue, RdpewaRequest, RpcCommand, WebAuthnPara, decode_all,
};
use sha2::{Digest as _, Sha256};

#[path = "../../crates/transitus-rdp/src/channels/webauthn/guard.rs"]
#[allow(dead_code)]
pub mod guard;

use guard::{
    CLIENT_DATA_HASH_LEN, GuardedOperation, Hresult, MAX_REQUEST_BYTES, MAX_TIMEOUT, MIN_TIMEOUT,
    Refusal, RequestGuard, Screened,
};

/// What a verdict amounts to, comparable across two screenings.
#[derive(Debug, PartialEq)]
enum Verdict {
    Refused(Refusal),
    Approved {
        command: u32,
        ctap_map: Option<Vec<u8>>,
    },
}

fn verdict(result: &Result<Screened, Refusal>) -> Verdict {
    match result {
        Err(refusal) => Verdict::Refused(*refusal),
        Ok(screened) => Verdict::Approved {
            command: screened.command(),
            ctap_map: match screened {
                Screened::WebAuthn(operation) => Some(operation.ctap_map().to_vec()),
                _ => None,
            },
        },
    }
}

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let screened = RequestGuard.screen(data);
    assert_eq!(
        verdict(&screened),
        verdict(&RequestGuard.screen(data)),
        "deterministic"
    );
    match &screened {
        Err(refusal) => {
            let hresult = refusal.hresult();
            assert!(
                hresult == Hresult::E_NOTIMPL || hresult == Hresult::E_INVALIDARG,
                "{refusal:?} answers {hresult}"
            );
            if data.len() > MAX_REQUEST_BYTES {
                assert_eq!(*refusal, Refusal::TooLarge);
            }
        }
        Ok(screened) => {
            assert!(data.len() <= MAX_REQUEST_BYTES);
            if let Screened::WebAuthn(operation) = screened {
                check_operation(operation);
            }
        }
    }
}

fn check_operation(operation: &GuardedOperation) {
    let kind = operation.kind();
    assert!(matches!(kind.subcommand(), 0x01 | 0x02));
    assert!(!operation.rp_id().is_empty());
    assert!((MIN_TIMEOUT..=MAX_TIMEOUT).contains(&operation.timeout()));
    let map = decode_all(operation.ctap_map())
        .and_then(CborValue::into_map)
        .expect("the re-encoded CTAP map decodes");
    for key in map.keys() {
        assert!(
            matches!(key, CborKey::Int(key) if kind.known_keys().contains(key)),
            "unknown key {key:?} kept"
        );
    }
    let hash = map
        .get(&CborKey::Int(kind.client_data_hash_key()))
        .and_then(|hash| hash.as_bytes().ok())
        .expect("a clientDataHash");
    assert_eq!(hash.len(), CLIENT_DATA_HASH_LEN);
    assert_eq!(hash, operation.client_data_hash());
    if let Some(json) = operation.client_data_json() {
        assert_eq!(Sha256::digest(json).as_slice(), hash);
    }
    assert_eq!(operation.ctap_command()[0], kind.subcommand());

    let rebuilt = RdpewaRequest {
        command: RpcCommand::WebAuthn,
        flags: operation.flags(),
        rp_id: Some(operation.rp_id().to_owned()),
        timeout_ms: 0,
        transaction_id: operation.transaction_id().to_vec(),
        client_data_json: operation.client_data_json().map(<[u8]>::to_vec),
        webauthn_para: Some(WebAuthnPara {
            cancellation_id: operation.cancellation_id().map(<[u8]>::to_vec),
            ..WebAuthnPara::default()
        }),
        request_body: operation.ctap_command(),
        raw: BTreeMap::new(),
    }
    .encode()
    .expect("rebuilt request");
    // The rebuilt request carries a default webAuthNPara; near the size limit it may not fit.
    if rebuilt.len() <= MAX_REQUEST_BYTES {
        match RequestGuard.screen(&rebuilt) {
            Ok(Screened::WebAuthn(again)) => {
                assert_eq!(
                    again.ctap_map(),
                    operation.ctap_map(),
                    "canonical fixed point"
                );
                assert_eq!(again.rp_id(), operation.rp_id());
            }
            other => panic!("the approved fields were refused: {other:?}"),
        }
    }
}

/// The seed requests, modelled on the examples of MS-RDPEWA section 4 (API_VERSION, IUVPAA,
/// CANCEL_CUR_OP, MakeCredential, GetAssertion) plus a hash-only GetAssertion and the two
/// raw-path commands. Every one passes the guard.
#[cfg(test)]
pub(crate) fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    let transaction_id: Vec<u8> = (0x10..0x20).collect();
    let cancellation_id: Vec<u8> = (0xa0..0xb0).collect();
    let para = |cancellation: bool| WebAuthnPara {
        cancellation_id: cancellation.then(|| cancellation_id.clone()),
        ..WebAuthnPara::default()
    };
    let request = |command, flags, rp_id: Option<&str>, json: Option<Vec<u8>>, body: Vec<u8>| {
        RdpewaRequest {
            command,
            flags,
            rp_id: rp_id.map(str::to_owned),
            timeout_ms: 60_000,
            transaction_id: transaction_id.clone(),
            client_data_json: json,
            webauthn_para: Some(para(command != RpcCommand::ApiVersion)),
            request_body: body,
            raw: BTreeMap::new(),
        }
        .encode()
        .expect("seed")
    };
    let text = |value: &str| CborValue::Text(value.to_owned());
    let text_map = |entries: Vec<(&str, CborValue)>| {
        CborValue::Map(
            entries
                .into_iter()
                .map(|(key, value)| (CborKey::text(key), value))
                .collect(),
        )
    };
    let credential = || {
        CborValue::Array(vec![text_map(vec![
            ("type", text("public-key")),
            ("id", CborValue::Bytes((0..32).collect())),
            (
                "transports",
                CborValue::Array(vec![text("usb"), text("nfc")]),
            ),
        ])])
    };
    let ctap = |subcommand: u8, map: Vec<(i64, CborValue)>| {
        let map = CborValue::Map(
            map.into_iter()
                .map(|(key, value)| (CborKey::Int(key), value))
                .collect(),
        );
        let mut body = vec![subcommand];
        body.extend(ironrdp_rdpewa::pdu::encode_to_vec(&map).expect("CTAP map"));
        body
    };
    let client_data = |kind: &str| {
        format!(
            r#"{{"type":"{kind}","challenge":"dGVzdC1jaGFsbGVuZ2U","origin":"https://webauthn.example.com","crossOrigin":false}}"#
        )
        .into_bytes()
    };
    let hash = |json: &[u8]| CborValue::Bytes(Sha256::digest(json).to_vec());

    let create = client_data("webauthn.create");
    let make_credential = ctap(
        0x01,
        vec![
            (1, hash(&create)),
            (
                2,
                text_map(vec![("id", text("example.com")), ("name", text("Example"))]),
            ),
            (
                3,
                text_map(vec![
                    ("id", CborValue::Bytes(vec![0x75; 16])),
                    ("name", text("user@example.com")),
                    ("displayName", text("User")),
                ]),
            ),
            (
                4,
                CborValue::Array(vec![
                    text_map(vec![
                        ("alg", CborValue::Negative(-7)),
                        ("type", text("public-key")),
                    ]),
                    text_map(vec![
                        ("alg", CborValue::Negative(-257)),
                        ("type", text("public-key")),
                    ]),
                ]),
            ),
            (5, credential()),
            (
                6,
                text_map(vec![
                    ("credProtect", CborValue::Unsigned(2)),
                    ("hmac-secret", CborValue::Bool(true)),
                ]),
            ),
            (7, text_map(vec![("rk", CborValue::Bool(true))])),
        ],
    );
    let get = client_data("webauthn.get");
    let get_assertion = |json: &[u8]| {
        ctap(
            0x02,
            vec![
                (1, text("example.com")),
                (2, hash(json)),
                (3, credential()),
                (
                    4,
                    text_map(vec![(
                        "hmac-secret",
                        CborValue::Map(BTreeMap::from([
                            (
                                CborKey::Int(1),
                                CborValue::Map(BTreeMap::from([
                                    (CborKey::Int(1), CborValue::Unsigned(2)),
                                    (CborKey::Int(3), CborValue::Negative(-25)),
                                    (CborKey::Int(-1), CborValue::Unsigned(1)),
                                    (CborKey::Int(-2), CborValue::Bytes(vec![0x58; 32])),
                                    (CborKey::Int(-3), CborValue::Bytes(vec![0x59; 32])),
                                ])),
                            ),
                            (CborKey::Int(2), CborValue::Bytes(vec![0x5a; 32])),
                            (CborKey::Int(3), CborValue::Bytes(vec![0x5b; 16])),
                        ])),
                    )]),
                ),
                (
                    5,
                    text_map(vec![
                        ("up", CborValue::Bool(true)),
                        ("uv", CborValue::Bool(false)),
                    ]),
                ),
            ],
        )
    };
    let get_hash_only = get_assertion(&get);
    vec![
        (
            "api_version",
            request(RpcCommand::ApiVersion, 0, None, None, Vec::new()),
        ),
        (
            "iuvpaa",
            request(RpcCommand::Iuvpaa, 0, None, None, Vec::new()),
        ),
        (
            "cancel",
            request(RpcCommand::CancelCurOp, 0, None, None, Vec::new()),
        ),
        (
            "make_credential",
            request(
                RpcCommand::WebAuthn,
                0x0040_0000,
                Some("example.com"),
                Some(create.clone()),
                make_credential,
            ),
        ),
        (
            "get_assertion",
            request(
                RpcCommand::WebAuthn,
                0x0080_0000,
                Some("example.com"),
                Some(get.clone()),
                get_assertion(&get),
            ),
        ),
        (
            "get_assertion_hash_only",
            request(RpcCommand::WebAuthn, 0, None, None, get_hash_only),
        ),
        (
            "get_credentials",
            request(
                RpcCommand::GetCredentials,
                0,
                Some("example.com"),
                None,
                Vec::new(),
            ),
        ),
        (
            "get_authenticator_list",
            request(RpcCommand::GetAuthenticatorList, 0, None, None, Vec::new()),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn every_seed_passes_the_guard() {
        for (name, seed) in seeds() {
            let screened = RequestGuard.screen(&seed);
            assert!(screened.is_ok(), "{name}: {screened:?}");
            run(&seed);
        }
    }

    /// Removing the guard's size check or its depth check fails this test: the input is refused
    /// as too large, and its first `MAX_REQUEST_BYTES` (IronRDP's own decoder would only call
    /// them malformed) as too deep.
    #[test]
    fn the_deep_nesting_regression_is_refused_by_the_size_and_the_depth_check() {
        let input = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("regressions/rdp_webauthn_decode/deep_nesting"),
        )
        .expect("the regression input");
        assert!(input.len() > MAX_REQUEST_BYTES);
        assert_eq!(RequestGuard.screen(&input).err(), Some(Refusal::TooLarge));
        assert_eq!(
            RequestGuard.screen(&input[..MAX_REQUEST_BYTES]).err(),
            Some(Refusal::TooDeep)
        );
        run(&input);
        run(&input[..MAX_REQUEST_BYTES]);
    }
}
