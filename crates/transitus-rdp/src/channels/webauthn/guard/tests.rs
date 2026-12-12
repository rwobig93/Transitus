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
    let escaped =
        client_data::parse(br#" { "origin" : "https://a.example" , "type" : "webauthn.create" } "#)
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

#[test]
fn a_cancel_id_in_the_request_body_is_read_and_preferred_over_the_para_copy() {
    let other = [0xee_u8; 16];
    for request in [
        cancel_with(&CANCELLATION_ID, None),
        cancel_with(&CANCELLATION_ID, Some(&other)),
    ] {
        match RequestGuard.screen(&request) {
            Ok(Screened::Cancel { cancellation_id }) => {
                assert_eq!(cancellation_id.as_deref(), Some(&CANCELLATION_ID[..]));
            }
            other => panic!("expected a cancel, got {other:?}"),
        }
    }
}

#[test]
fn a_cancel_id_only_in_the_para_is_the_fallback() {
    let request = cancel_with(&[], Some(&CANCELLATION_ID));
    match RequestGuard.screen(&request) {
        Ok(Screened::Cancel { cancellation_id }) => {
            assert_eq!(cancellation_id.as_deref(), Some(&CANCELLATION_ID[..]));
        }
        other => panic!("expected a cancel, got {other:?}"),
    }
}

// Kept local rather than shared with the channel tests: the fuzz crate includes this module on its
// own, without the rest of the channel code.
const CANCELLATION_ID: [u8; 16] = [
    0x5a, 0x0c, 0x77, 0x31, 0xe2, 0x4b, 0x9d, 0x08, 0x6f, 0x15, 0xa3, 0xc4, 0x2e, 0x91, 0xb0, 0x6d,
];

/// A CANCEL_CUR_OP carrying the id in the request body and/or the para copy.
fn cancel_with(body: &[u8], para: Option<&[u8]>) -> Vec<u8> {
    RdpewaRequest {
        command: RpcCommand::CancelCurOp,
        flags: 0,
        rp_id: None,
        timeout_ms: 0,
        transaction_id: vec![0x10; 16],
        client_data_json: None,
        webauthn_para: para.map(|id| ironrdp_rdpewa::pdu::WebAuthnPara {
            cancellation_id: Some(id.to_vec()),
            ..ironrdp_rdpewa::pdu::WebAuthnPara::default()
        }),
        request_body: body.to_vec(),
        raw: BTreeMap::new(),
    }
    .encode()
    .expect("request")
}
