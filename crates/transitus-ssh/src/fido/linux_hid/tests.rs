//! The HID backend against scripted keys: each answers CTAP2 commands from a queue and records
//! what it was sent, so the requests are checked byte for byte against `transitus-fido`'s
//! encoding. A U2F-only key answers `U2F_AUTHENTICATE` with a software P-256 key.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::Instant;

use transitus_fido::ctap::command::{CREDENTIAL_MANAGEMENT, GET_ASSERTION, GET_INFO};
use transitus_fido::ctaphid::CtapReply;

use super::*;

const APPLICATION: &str = "ssh:";
const HANDLE: &[u8] = b"key-handle";
const MESSAGE: &[u8] = b"session data to sign";
const PIN: &str = "735190";
const TOKEN: &[u8] = b"pin-token-fixture-32-bytes-long!";
/// The P-256 base point, a valid public key.
const P256_X: [u8; 32] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
];
const P256_Y: [u8; 32] = [
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

/// Just enough CBOR to script key answers.
enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(&'static str),
    Bool(bool),
    Map(Vec<(Cbor, Cbor)>),
}

impl Cbor {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut Vec<u8>) {
        fn head(out: &mut Vec<u8>, major: u8, n: u64) {
            match n {
                0..24 => out.push((major << 5) | n as u8),
                24..256 => out.extend([(major << 5) | 24, n as u8]),
                _ => {
                    out.push((major << 5) | 25);
                    out.extend((n as u16).to_be_bytes());
                }
            }
        }
        match self {
            Self::Int(n) if *n >= 0 => head(out, 0, *n as u64),
            Self::Int(n) => head(out, 1, (-1 - n) as u64),
            Self::Bytes(bytes) => {
                head(out, 2, bytes.len() as u64);
                out.extend(bytes);
            }
            Self::Text(text) => {
                head(out, 3, text.len() as u64);
                out.extend(text.as_bytes());
            }
            Self::Bool(value) => out.push(if *value { 0xf5 } else { 0xf4 }),
            Self::Map(entries) => {
                head(out, 5, entries.len() as u64);
                for (key, value) in entries {
                    key.write(out);
                    value.write(out);
                }
            }
        }
    }
}

fn int_map(entries: Vec<(i64, Cbor)>) -> Cbor {
    Cbor::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Cbor::Int(k), v))
            .collect(),
    )
}

fn text_map(entries: Vec<(&'static str, Cbor)>) -> Cbor {
    Cbor::Map(
        entries
            .into_iter()
            .map(|(k, v)| (Cbor::Text(k), v))
            .collect(),
    )
}

fn hash(data: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(data).to_vec()
}

fn auth_data(flags: u8, counter: u32) -> Vec<u8> {
    let mut data = hash(APPLICATION.as_bytes());
    data.push(flags);
    data.extend(counter.to_be_bytes());
    data
}

/// A successful getAssertion answer.
fn signed(counter: u32) -> (u8, Vec<u8>) {
    let map = int_map(vec![
        (2, Cbor::Bytes(auth_data(0x01, counter))),
        (3, Cbor::Bytes(vec![0xAB; 64])),
    ]);
    (0, map.encode())
}

fn status(status: u8) -> (u8, Vec<u8>) {
    (status, Vec::new())
}

/// What one scripted key was sent; `cancelled` once a held exchange saw the cancel flag.
#[derive(Default)]
struct Seen {
    commands: Vec<(u8, Vec<u8>)>,
    /// The control bytes of the U2F requests.
    u2f: Vec<u8>,
    cancelled: bool,
}

/// What a U2F-only key holds: one handle and its private key.
#[derive(Clone)]
struct U2fKey {
    handle: &'static [u8],
    key: p256::ecdsa::SigningKey,
}

impl U2fKey {
    fn holding(handle: &'static [u8]) -> Self {
        Self {
            handle,
            key: p256::ecdsa::SigningKey::from_slice(&[7; 32]).expect("a scalar"),
        }
    }

    fn sk_key(&self) -> super::super::SkKey {
        let point = self.key.verifying_key().to_sec1_point(false);
        let public =
            super::super::sk_public_key(SkAlgorithm::EcdsaP256, point.as_bytes(), APPLICATION)
                .expect("public key");
        super::super::SkKey::new(public, HANDLE.to_vec(), 0x01, "u2f").expect("sk key")
    }

    /// The answer of a key that is being touched.
    fn answer(&self, apdu: &[u8]) -> Vec<u8> {
        use p256::ecdsa::signature::Signer as _;

        let (challenge, rest) = apdu[7..].split_at(32);
        let (application, rest) = rest.split_at(32);
        let handle = &rest[1..1 + usize::from(rest[0])];
        if handle != self.handle {
            return vec![0x6A, 0x80];
        }
        if apdu[2] == 0x07 {
            return vec![0x69, 0x85];
        }
        let mut answer = vec![1, 0, 0, 0, 9];
        let signed = [application, &answer, challenge].concat();
        let signature: p256::ecdsa::Signature = self.key.sign(&signed);
        answer.extend(signature.to_der().as_bytes());
        answer.extend([0x90, 0x00]);
        answer
    }
}

struct Device {
    product: &'static str,
    replies: Mutex<VecDeque<(u8, Vec<u8>)>>,
    seen: Arc<Mutex<Seen>>,
    /// Holds the first command until the exchange is cancelled.
    hold: bool,
    unopenable: bool,
    /// Set for a key without CTAP2.
    u2f: Option<U2fKey>,
}

impl Device {
    fn u2f(key: U2fKey) -> Self {
        Self {
            product: "U2F Fixture",
            u2f: Some(key),
            ..Self::answering([])
        }
    }

    fn u2f_controls(&self) -> Vec<u8> {
        self.seen.lock().unwrap().u2f.clone()
    }

    fn answering(replies: impl IntoIterator<Item = (u8, Vec<u8>)>) -> Self {
        Self {
            product: "Fixture Key",
            replies: Mutex::new(replies.into_iter().collect()),
            seen: Arc::default(),
            hold: false,
            unopenable: false,
            u2f: None,
        }
    }

    fn commands(&self) -> Vec<(u8, Vec<u8>)> {
        self.seen.lock().unwrap().commands.clone()
    }
}

struct Channel {
    replies: VecDeque<(u8, Vec<u8>)>,
    seen: Arc<Mutex<Seen>>,
    hold: bool,
    u2f: Option<U2fKey>,
}

impl U2fChannel for Channel {
    fn supports_ctap2(&self) -> bool {
        self.u2f.is_none()
    }

    fn message(
        &mut self,
        apdu: &[u8],
        _exchange: Exchange<'_>,
    ) -> Result<Vec<u8>, transitus_fido::FidoError> {
        self.seen.lock().unwrap().u2f.push(apdu[2]);
        Ok(self.u2f.as_ref().expect("a U2F key").answer(apdu))
    }
}

impl CtapChannel for Channel {
    fn ctap2(
        &mut self,
        command: u8,
        cbor: &[u8],
        exchange: Exchange<'_>,
    ) -> Result<CtapReply, transitus_fido::FidoError> {
        self.seen
            .lock()
            .unwrap()
            .commands
            .push((command, cbor.to_vec()));
        if self.hold {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if exchange
                    .cancelled
                    .is_some_and(|flag| flag.load(Ordering::Acquire))
                {
                    self.seen.lock().unwrap().cancelled = true;
                    return Err(transitus_fido::FidoError::Cancelled);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            return Err(transitus_fido::FidoError::Timeout);
        }
        let (status, data) = self
            .replies
            .pop_front()
            .ok_or_else(|| transitus_fido::FidoError::Protocol("no scripted reply".into()))?;
        Ok(CtapReply { status, data })
    }
}

#[derive(Default)]
struct Keys {
    devices: Vec<Device>,
    /// The token requests made, in `Debug` form.
    tokens: Mutex<Vec<String>>,
}

impl Keys {
    fn of(devices: impl IntoIterator<Item = Device>) -> Self {
        Self {
            devices: devices.into_iter().collect(),
            tokens: Mutex::default(),
        }
    }

    fn tokens(&self) -> Vec<String> {
        self.tokens.lock().unwrap().clone()
    }
}

impl UsbSource for Keys {
    type Channel = Channel;

    fn list(&self) -> Result<Vec<HidDeviceInfo>, FidoError> {
        Ok(self
            .devices
            .iter()
            .enumerate()
            .map(|(index, device)| HidDeviceInfo {
                path: format!("usb{index}"),
                vendor_id: 0x1050,
                product_id: 0x0407,
                product: device.product.to_owned(),
            })
            .collect())
    }

    fn open(&self, info: &HidDeviceInfo) -> Result<Channel, FidoError> {
        let device = &self.devices[info.path["usb".len()..].parse::<usize>().unwrap()];
        if device.unopenable {
            return Err(FidoError::Backend("access denied".into()));
        }
        Ok(Channel {
            replies: std::mem::take(&mut *device.replies.lock().unwrap()),
            seen: device.seen.clone(),
            hold: device.hold,
            u2f: device.u2f.clone(),
        })
    }

    fn pin_token(
        &self,
        _channel: &mut Channel,
        pin: &str,
        request: TokenRequest<'_>,
    ) -> Result<PinToken, FidoError> {
        self.tokens.lock().unwrap().push(format!("{request:?}"));
        if pin == PIN {
            Ok(PinToken::from_bytes(TOKEN.to_vec()))
        } else {
            Err(FidoError::PinInvalid)
        }
    }
}

fn request(pin: Option<&str>) -> OwnedRequest {
    OwnedRequest {
        application: APPLICATION.to_owned(),
        client_data_hash: hash(MESSAGE).try_into().unwrap(),
        key_handle: HANDLE.to_vec(),
        algorithm: SkAlgorithm::EcdsaP256,
        user_verification: false,
        pin: pin.map(|pin| Zeroizing::new(pin.to_owned())),
    }
}

fn sign(keys: &Keys, pin: Option<&str>) -> Result<AssertionResponse, FidoError> {
    blocking_assertion(keys, &request(pin), &AtomicBool::new(false))
}

/// The getAssertion map the backend must send for [`request`].
fn expected_request(user_presence: bool, token: Option<&PinToken>) -> Vec<u8> {
    let client_data_hash = hash(MESSAGE);
    GetAssertion {
        allow_list: &[HANDLE],
        user_presence,
        pin_token: token,
        ..GetAssertion::new(APPLICATION, &client_data_hash)
    }
    .encode()
}

#[test]
fn the_assertion_sends_sha256_of_the_data_and_the_key_handle() {
    let keys = Keys::of([Device::answering([signed(7)])]);

    let response = sign(&keys, None).expect("signed");

    assert_eq!(
        keys.devices[0].commands(),
        [(GET_ASSERTION, expected_request(true, None))]
    );
    assert_eq!(response.authenticator_data, auth_data(0x01, 7));
    assert_eq!(response.signature, [0xAB; 64]);
    assert!(keys.tokens().is_empty());
}

#[test]
fn a_pin_adds_the_auth_param_of_a_default_token_over_the_hash() {
    let keys = Keys::of([Device::answering([signed(1)])]);

    sign(&keys, Some(PIN)).expect("signed");

    let token = PinToken::from_bytes(TOKEN.to_vec());
    assert_eq!(
        keys.devices[0].commands(),
        [(GET_ASSERTION, expected_request(true, Some(&token)))]
    );
    assert_eq!(keys.tokens(), ["Default"]);
    assert_eq!(
        sign(&keys, Some("000000")).err(),
        Some(FidoError::PinInvalid)
    );
}

#[test]
fn ctap_status_messages_map_to_fido_errors() {
    for (answer, expected) in [
        (0x31, FidoError::PinInvalid),
        (0x36, FidoError::PinRequired),
        (0x32, FidoError::PinBlocked),
        (0x34, FidoError::PinAuthBlocked),
        (0x2E, FidoError::NoCredential),
        (0x2F, FidoError::Timeout),
    ] {
        let keys = Keys::of([Device::answering([status(answer)])]);
        assert_eq!(sign(&keys, None).err(), Some(expected), "{answer:#x}");
    }
    let keys = Keys::of([Device::answering([status(0x27)])]);
    assert!(matches!(sign(&keys, None), Err(FidoError::Backend(_))));
    assert_eq!(
        sign(&Keys::default(), None).err(),
        Some(FidoError::NoDevice)
    );
}

#[test]
fn a_temporary_block_says_to_unplug_the_key() {
    let message = |answer| {
        let keys = Keys::of([Device::answering([status(answer)])]);
        sign(&keys, None).expect_err("blocked").to_string()
    };

    assert_eq!(
        message(0x34),
        "the security key PIN is temporarily blocked; unplug the key, plug it in again and retry"
    );
    assert!(message(0x32).contains("must be reset"));
}

#[test]
fn with_several_keys_a_silent_probe_finds_the_one_holding_the_credential() {
    let stranger = Device::answering([status(0x2E)]);
    let broken = Device {
        unopenable: true,
        ..Device::answering([])
    };
    let holder = Device::answering([signed(0), signed(3)]);
    let keys = Keys::of([stranger, broken, holder]);

    let response = sign(&keys, None).expect("signed");

    let probe = (GET_ASSERTION, expected_request(false, None));
    assert_eq!(keys.devices[0].commands(), std::slice::from_ref(&probe));
    assert_eq!(
        keys.devices[2].commands(),
        [probe, (GET_ASSERTION, expected_request(true, None))],
        "the probe needs no touch, the assertion does"
    );
    assert_eq!(response.authenticator_data, auth_data(0x01, 3));

    let keys = Keys::of([
        Device::answering([status(0x2E)]),
        Device::answering([status(0x27)]),
    ]);
    assert_eq!(sign(&keys, None).err(), Some(FidoError::NoCredential));
}

#[test]
fn a_probe_answered_with_pin_required_selects_that_key() {
    let keys = Keys::of([
        Device::answering([status(0x2E)]),
        Device::answering([status(0x36), signed(1)]),
    ]);
    sign(&keys, Some(PIN)).expect("signed");
    assert_eq!(keys.devices[1].commands().len(), 2);
}

#[tokio::test]
async fn dropping_the_assertion_cancels_the_keys_wait_for_a_touch() {
    let device = Device {
        hold: true,
        ..Device::answering([])
    };
    let seen = device.seen.clone();
    let keys = Arc::new(Keys::of([device]));

    let pending = assertion(keys, request(None));
    let outcome = tokio::time::timeout(Duration::from_millis(50), pending).await;

    assert!(outcome.is_err(), "still waiting for the touch");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !seen.lock().unwrap().cancelled && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        seen.lock().unwrap().cancelled,
        "the exchange saw the cancel"
    );
}

fn site(id: &'static str, name: Option<&'static str>, total: Option<i64>) -> (u8, Vec<u8>) {
    let mut rp = vec![("id", Cbor::Text(id))];
    if let Some(name) = name {
        rp.push(("name", Cbor::Text(name)));
    }
    let mut map = vec![(3, text_map(rp)), (4, Cbor::Bytes(hash(id.as_bytes())))];
    if let Some(total) = total {
        map.push((5, Cbor::Int(total)));
    }
    (0, int_map(map).encode())
}

fn resident(
    handle: &'static [u8],
    user: &'static str,
    public_key: Cbor,
    total: Option<i64>,
    protect: i64,
) -> (u8, Vec<u8>) {
    let mut map = vec![
        (
            6,
            text_map(vec![
                ("id", Cbor::Bytes(user.as_bytes().to_vec())),
                ("name", Cbor::Text(user)),
                ("displayName", Cbor::Text("Display")),
            ]),
        ),
        (
            7,
            text_map(vec![
                ("id", Cbor::Bytes(handle.to_vec())),
                ("type", Cbor::Text("public-key")),
            ]),
        ),
        (8, public_key),
    ];
    if let Some(total) = total {
        map.push((9, Cbor::Int(total)));
    }
    map.push((0x0A, Cbor::Int(protect)));
    (0, int_map(map).encode())
}

fn info(options: &[&'static str]) -> (u8, Vec<u8>) {
    let options = options
        .iter()
        .map(|option| (Cbor::Text(option), Cbor::Bool(true)))
        .collect();
    (0, int_map(vec![(4, Cbor::Map(options))]).encode())
}

#[test]
fn resident_ssh_keys_are_listed_with_a_credential_management_token() {
    let ed25519 = int_map(vec![
        (1, Cbor::Int(1)),
        (3, Cbor::Int(-8)),
        (-1, Cbor::Int(6)),
        (-2, Cbor::Bytes(vec![7; 32])),
    ]);
    let p256 = int_map(vec![
        (1, Cbor::Int(2)),
        (3, Cbor::Int(-7)),
        (-1, Cbor::Int(1)),
        (-2, Cbor::Bytes(P256_X.to_vec())),
        (-3, Cbor::Bytes(P256_Y.to_vec())),
    ]);
    let keys = Keys::of([Device::answering([
        info(&["clientPin", "credMgmt", "pinUvAuthToken"]),
        site("ssh:", Some("OpenSSH"), Some(2)),
        site("webauthn.example", None, None),
        resident(b"handle-1", "alice", ed25519, Some(2), 3),
        resident(b"handle-2", "bob", p256, None, 1),
    ])]);

    let found = blocking_resident_keys(&keys, Some(PIN)).expect("listed");

    let summary: Vec<_> = found
        .iter()
        .map(|key| {
            (
                key.algorithm(),
                key.application.as_str(),
                key.rp_name.as_str(),
                key.user_name.as_str(),
                key.user_display_name.as_str(),
                key.requires_user_verification,
                key.device_label.as_str(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            (
                SkAlgorithm::Ed25519,
                "ssh:",
                "OpenSSH",
                "alice",
                "Display",
                true,
                "Fixture Key"
            ),
            (
                SkAlgorithm::EcdsaP256,
                "ssh:",
                "OpenSSH",
                "bob",
                "Display",
                false,
                "Fixture Key"
            ),
        ]
    );
    assert_eq!(
        found[0].to_sk_key().key_handle(),
        b"handle-1",
        "the credential id is the key handle"
    );
    assert_eq!(
        keys.tokens(),
        [format!(
            "{:?}",
            TokenRequest::Permissions {
                permissions: 0x04,
                rp_id: None
            }
        )]
    );
    let commands: Vec<u8> = keys.devices[0]
        .commands()
        .iter()
        .map(|(command, _)| *command)
        .collect();
    assert_eq!(
        commands,
        [
            GET_INFO,
            CREDENTIAL_MANAGEMENT,
            CREDENTIAL_MANAGEMENT,
            CREDENTIAL_MANAGEMENT,
            CREDENTIAL_MANAGEMENT
        ],
        "info, both sites, the ssh: credentials only"
    );
}

#[test]
fn a_key_without_resident_keys_lists_none() {
    let keys = Keys::of([Device::answering([
        info(&["credentialMgmtPreview"]),
        status(0x2E),
    ])]);
    assert_eq!(
        blocking_resident_keys(&keys, Some(PIN)).map(|found| found.len()),
        Ok(0)
    );
    assert_eq!(
        keys.tokens(),
        ["Default"],
        "the prototype takes the default token"
    );
}

#[test]
fn listing_needs_a_pin_a_key_with_credential_management_and_a_key() {
    let keys = Keys::of([Device::answering([info(&["credMgmt", "pinUvAuthToken"])])]);
    assert_eq!(
        blocking_resident_keys(&keys, None).err(),
        Some(FidoError::PinRequired)
    );
    let keys = Keys::of([Device::answering([info(&["clientPin"])])]);
    assert!(matches!(
        blocking_resident_keys(&keys, Some(PIN)),
        Err(FidoError::NotSupported(_))
    ));
    assert_eq!(
        blocking_resident_keys(&Keys::default(), Some(PIN)).err(),
        Some(FidoError::NoDevice)
    );
}

#[test]
fn an_ecdsa_sk_signature_from_a_u2f_key_verifies() {
    let u2f = U2fKey::holding(HANDLE);
    let keys = Keys::of([Device::u2f(u2f.clone())]);

    let response = sign(&keys, None).expect("signed");

    assert_eq!(response.authenticator_data, auth_data(0x01, 9));
    let verified =
        super::super::verify_assertion(&u2f.sk_key(), MESSAGE, &response).expect("verifies");
    assert_eq!((verified.flags, verified.counter), (0x01, 9));
    assert!(super::super::verify_assertion(&u2f.sk_key(), b"other data", &response).is_err());
    assert_eq!(keys.devices[0].u2f_controls(), [0x03]);
    assert!(keys.devices[0].commands().is_empty(), "no CTAP2 command");

    let stranger = Keys::of([Device::u2f(U2fKey::holding(b"another"))]);
    assert_eq!(sign(&stranger, None).err(), Some(FidoError::NoCredential));
}

#[test]
fn an_ed25519_sk_key_on_a_u2f_key_is_not_supported() {
    let refused = [
        OwnedRequest {
            algorithm: SkAlgorithm::Ed25519,
            ..request(None)
        },
        OwnedRequest {
            user_verification: true,
            ..request(None)
        },
        request(Some(PIN)),
    ];
    for request in refused {
        let keys = Keys::of([Device::u2f(U2fKey::holding(HANDLE))]);
        let err = blocking_assertion(&keys, &request, &AtomicBool::new(false)).err();
        assert!(
            matches!(&err, Some(FidoError::NotSupported(text)) if text.contains("only U2F")),
            "{err:?}"
        );
        assert!(
            keys.devices[0].u2f_controls().is_empty(),
            "nothing was sent"
        );
        assert!(keys.tokens().is_empty(), "and no PIN");
    }
}

#[test]
fn the_u2f_probe_picks_the_key_that_holds_the_handle() {
    let keys = Keys::of([
        Device::answering([status(0x2E)]),
        Device::u2f(U2fKey::holding(b"another")),
        Device::u2f(U2fKey::holding(HANDLE)),
    ]);
    sign(&keys, None).expect("signed");
    assert_eq!(keys.devices[1].u2f_controls(), [0x07]);
    assert_eq!(
        keys.devices[2].u2f_controls(),
        [0x07, 0x03],
        "the check takes no touch, the signature does"
    );

    // A U2F key beside the CTAP2 key that holds the credential is passed over.
    let keys = Keys::of([
        Device::u2f(U2fKey::holding(b"another")),
        Device::answering([signed(0), signed(3)]),
    ]);
    sign(&keys, None).expect("signed");
    assert_eq!(keys.devices[1].commands().len(), 2);
}

#[test]
fn resident_key_listing_skips_a_u2f_key() {
    let keys = Keys::of([
        Device::u2f(U2fKey::holding(HANDLE)),
        Device::answering([info(&["credentialMgmtPreview"]), status(0x2E)]),
    ]);
    assert_eq!(
        blocking_resident_keys(&keys, Some(PIN)).map(|found| found.len()),
        Ok(0)
    );
    assert_eq!(keys.devices[1].commands().len(), 2, "the other key is read");

    let keys = Keys::of([Device::u2f(U2fKey::holding(HANDLE))]);
    let err = blocking_resident_keys(&keys, Some(PIN)).err();
    assert!(
        matches!(&err, Some(FidoError::NotSupported(text)) if text.contains("U2F Fixture")),
        "{err:?}"
    );
}
