//! The HID backend through the real channel pipeline, against virtual security keys that speak
//! CTAPHID: they reassemble every packet the backend writes, answer CTAP2 commands from a
//! script and record what they received.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ironrdp_rdpewa::pdu::{CborKey, CborValue, RpcCommand, WebAuthnResponsePayload, decode_all};
use transitus_fido::ctaphid::REPORT_SIZE;

use super::super::tests::{
    Answer as Consent, CANCELLATION_ID, Ceremony, FakePrompter, FakeSites, Harness, RP_ID, cancel,
    capture_log, command, hresult,
};
use super::super::{Hresult, RequestGuard, Screened};
use super::*;

const CID: [u8; 4] = [0x0A, 0x0B, 0x0C, 0x0D];
const BROADCAST: [u8; 4] = [0xFF; 4];
const INIT: u8 = 0x86;
const CBOR: u8 = 0x90;
const CANCEL: u8 = 0x91;
const KEEPALIVE: u8 = 0xBB;
const AAGUID: [u8; 16] = [
    0x2f, 0xc0, 0x57, 0x9f, 0x81, 0x13, 0x47, 0xea, 0xb1, 0x16, 0xbb, 0x5a, 0x8d, 0xb9, 0x20, 0x2a,
];
const PIN: &str = "735190";
const TOKEN: &[u8] = b"pin-token-fixture-32-bytes-long!";
const RETRIES: u32 = 8;
/// `WEBAUTHN_CTAP_FLAG_UV_REQUIRED`.
const UV_REQUIRED: u32 = 0x0040_0000;
/// What the key answers MakeCredential and GetAssertion with: status OK and a map.
const RESPONSE: &[u8] = &[
    0x00, 0xa2, 0x01, 0x43, 0xc0, 0xff, 0xee, 0x02, 0x44, 0xde, 0xad, 0xbe, 0xef,
];

// ---- a virtual key ----

/// What one key does and what it saw.
struct KeyState {
    product: String,
    client_pin: Option<bool>,
    built_in_uv: bool,
    retries: u32,
    /// Holds MakeCredential and GetAssertion with "user presence needed" until CANCEL.
    hold: bool,
    /// Refuses MakeCredential without pinUvAuthParam (CTAP 2.0 with a PIN set).
    demand_pin: bool,
    holding: bool,
    outgoing: VecDeque<[u8; REPORT_SIZE]>,
    incoming: Option<(u8, usize, Vec<u8>)>,
    /// Every report written to the key.
    reports: usize,
    /// Every CTAP2 command (command byte, then CBOR).
    commands: Vec<Vec<u8>>,
    cancels: usize,
    pin_tokens: usize,
}

#[derive(Clone)]
struct Key(Arc<Mutex<KeyState>>);

impl Key {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(KeyState {
            product: "Fixture Key".to_owned(),
            client_pin: None,
            built_in_uv: false,
            retries: RETRIES,
            hold: false,
            demand_pin: false,
            holding: false,
            outgoing: VecDeque::new(),
            incoming: None,
            reports: 0,
            commands: Vec::new(),
            cancels: 0,
            pin_tokens: 0,
        })))
    }

    fn with_pin(self) -> Self {
        self.state().client_pin = Some(true);
        self
    }

    fn with_built_in_uv(self) -> Self {
        self.state().built_in_uv = true;
        self
    }

    fn demanding_the_pin(self) -> Self {
        self.state().demand_pin = true;
        self
    }

    fn holding(self) -> Self {
        self.state().hold = true;
        self
    }

    fn state(&self) -> std::sync::MutexGuard<'_, KeyState> {
        self.0.lock().expect("key")
    }

    /// The CTAP2 commands with the given command byte, without it.
    fn sent(&self, ctap_command: u8) -> Vec<Vec<u8>> {
        self.state()
            .commands
            .iter()
            .filter(|message| message.first() == Some(&ctap_command))
            .map(|message| message[1..].to_vec())
            .collect()
    }

    /// The one MakeCredential or GetAssertion map the key received.
    fn ceremony_map(&self, kind: OperationKind) -> BTreeMap<CborKey, CborValue> {
        let sent = self.sent(kind.subcommand());
        assert_eq!(sent.len(), 1, "one ceremony command");
        decode_all(&sent[0])
            .and_then(CborValue::into_map)
            .expect("CTAP map")
    }
}

fn packets(cid: [u8; 4], command: u8, data: &[u8]) -> Vec<[u8; REPORT_SIZE]> {
    let mut out = Vec::new();
    let mut first = [0u8; REPORT_SIZE];
    first[..4].copy_from_slice(&cid);
    first[4] = command;
    first[5..7].copy_from_slice(&u16::try_from(data.len()).expect("short").to_be_bytes());
    let head = data.len().min(REPORT_SIZE - 7);
    first[7..7 + head].copy_from_slice(&data[..head]);
    out.push(first);
    for (sequence, chunk) in data[head..].chunks(REPORT_SIZE - 5).enumerate() {
        let mut packet = [0u8; REPORT_SIZE];
        packet[..4].copy_from_slice(&cid);
        packet[4] = u8::try_from(sequence).expect("sequence");
        packet[5..5 + chunk.len()].copy_from_slice(chunk);
        out.push(packet);
    }
    out
}

/// Whether the CTAP map `cbor` has the integer key `key`.
fn has_key(cbor: &[u8], key: i64) -> bool {
    decode_all(cbor)
        .and_then(CborValue::into_map)
        .is_ok_and(|map| map.contains_key(&CborKey::Int(key)))
}

fn cbor(entries: Vec<(CborKey, CborValue)>) -> Vec<u8> {
    encode_ctap(&CborValue::Map(entries.into_iter().collect()))
}

impl KeyState {
    fn reply(&mut self, command: u8, data: &[u8]) {
        let cid = if command == INIT { BROADCAST } else { CID };
        self.outgoing.extend(packets(cid, command, data));
    }

    fn info(&self) -> Vec<u8> {
        let mut options = vec![(CborKey::text("up"), CborValue::Bool(true))];
        if let Some(pin) = self.client_pin {
            options.push((CborKey::text("clientPin"), CborValue::Bool(pin)));
        }
        if self.built_in_uv {
            options.push((CborKey::text("uv"), CborValue::Bool(true)));
        }
        let mut info = vec![0x00];
        info.extend(cbor(vec![
            (
                CborKey::Int(1),
                CborValue::Array(vec![CborValue::Text("FIDO_2_0".into())]),
            ),
            (CborKey::Int(3), CborValue::Bytes(AAGUID.to_vec())),
            (
                CborKey::Int(4),
                CborValue::Map(options.into_iter().collect()),
            ),
            (CborKey::Int(5), CborValue::Unsigned(1200)),
            (
                CborKey::Int(6),
                CborValue::Array(vec![CborValue::Unsigned(1)]),
            ),
        ]));
        info
    }

    fn message(&mut self, command: u8, data: Vec<u8>) {
        match command {
            INIT => {
                let mut answer = data[..8].to_vec();
                answer.extend_from_slice(&CID);
                answer.extend_from_slice(&[2, 1, 0, 0, 0x05]);
                self.reply(INIT, &answer);
            }
            CANCEL => {
                self.cancels += 1;
                if self.holding {
                    self.holding = false;
                    // CTAP2_ERR_KEEPALIVE_CANCEL
                    self.reply(CBOR, &[0x2D]);
                }
            }
            CBOR => {
                self.commands.push(data.clone());
                match data.first() {
                    Some(&GET_INFO) => {
                        let info = self.info();
                        self.reply(CBOR, &info);
                    }
                    Some(&CLIENT_PIN) => {
                        let mut answer = vec![0x00];
                        answer.extend(cbor(vec![(
                            CborKey::Int(3),
                            CborValue::Unsigned(u64::from(self.retries)),
                        )]));
                        self.reply(CBOR, &answer);
                    }
                    Some(0x0B) => self.reply(CBOR, &[0x00]),
                    Some(0x01) if self.demand_pin && !has_key(&data[1..], 8) => {
                        self.reply(CBOR, &[0x36]);
                    }
                    Some(0x01 | 0x02) if self.hold => self.holding = true,
                    Some(0x01 | 0x02) => self.reply(CBOR, RESPONSE),
                    _ => self.reply(CBOR, &[0x01]),
                }
            }
            _ => {}
        }
    }
}

/// One opened handle of a virtual key.
struct KeyIo(Key);

impl HidIo for KeyIo {
    fn write_report(&mut self, report: &[u8; REPORT_SIZE]) -> Result<(), FidoError> {
        let mut state = self.0.state();
        state.reports += 1;
        if report[4] & 0x80 != 0 {
            let len = usize::from(u16::from_be_bytes([report[5], report[6]]));
            let data = report[7..7 + len.min(REPORT_SIZE - 7)].to_vec();
            state.incoming = Some((report[4], len, data));
        } else if let Some((_, _, data)) = &mut state.incoming {
            data.extend_from_slice(&report[5..]);
        }
        if let Some((command, len, data)) = state.incoming.take() {
            if data.len() >= len {
                state.message(command, data[..len].to_vec());
            } else {
                state.incoming = Some((command, len, data));
            }
        }
        Ok(())
    }

    fn read_report(&mut self, timeout: Duration) -> Result<Option<[u8; REPORT_SIZE]>, FidoError> {
        let mut state = self.0.state();
        if let Some(report) = state.outgoing.pop_front() {
            return Ok(Some(report));
        }
        let holding = state.holding;
        drop(state);
        std::thread::sleep(timeout.min(Duration::from_millis(2)));
        Ok(holding.then(|| packets(CID, KEEPALIVE, &[2])[0]))
    }
}

/// The connected virtual keys.
#[derive(Default)]
struct Keys {
    keys: Vec<Key>,
    listed: AtomicUsize,
}

impl Keys {
    fn of(keys: &[&Key]) -> Self {
        Self {
            keys: keys.iter().map(|key| (*key).clone()).collect(),
            listed: AtomicUsize::new(0),
        }
    }

    fn key(&self, path: &str) -> Result<&Key, FidoError> {
        path.strip_prefix("/dev/hidraw")
            .and_then(|index| index.parse::<usize>().ok())
            .and_then(|index| self.keys.get(index))
            .ok_or(FidoError::NoDevice)
    }
}

impl SecurityKeys for Keys {
    type Io = KeyIo;

    fn list(&self) -> Result<Vec<HidDeviceInfo>, FidoError> {
        self.listed.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .keys
            .iter()
            .enumerate()
            .map(|(index, key)| HidDeviceInfo {
                path: format!("/dev/hidraw{index}"),
                vendor_id: 0x1050,
                product_id: 0x0407,
                product: key.state().product.clone(),
            })
            .collect())
    }

    fn open(&self, path: &str) -> Result<KeyIo, FidoError> {
        Ok(KeyIo(self.key(path)?.clone()))
    }

    fn pin_token(&self, path: &str, pin: &str) -> Result<PinToken, FidoError> {
        let mut state = self.key(path)?.state();
        state.pin_tokens += 1;
        if pin == PIN {
            state.retries = RETRIES;
            Ok(PinToken::from_bytes(TOKEN.to_vec()))
        } else {
            state.retries -= 1;
            Err(FidoError::PinInvalid)
        }
    }
}

// ---- harness ----

fn session(keys: &[&Key], prompter: FakePrompter, prompt: bool) -> Harness<HidBackend<Keys>> {
    Harness::with_prompter(
        HidBackend::with_keys(Keys::of(keys)),
        prompter,
        prompt,
        FakeSites::new(true),
    )
}

/// No Allow question; the PIN questions are answered with `pins`.
fn unprompted(keys: &[&Key], pins: &[Option<&str>]) -> Harness<HidBackend<Keys>> {
    session(
        keys,
        FakePrompter::new(Consent::Deny).with_pins(pins),
        false,
    )
}

fn payload(response: &ironrdp_rdpewa::pdu::RdpewaResponse) -> WebAuthnResponsePayload {
    assert_eq!(hresult(response), Hresult::S_OK);
    WebAuthnResponsePayload::decode(&response.payload).expect("payload")
}

/// The guard's CTAP map of `ceremony`.
fn guarded_map(ceremony: &Ceremony) -> Vec<u8> {
    match RequestGuard.screen(&ceremony.encode()).expect("valid") {
        Screened::WebAuthn(operation) => operation.ctap_map().to_vec(),
        other => panic!("not a ceremony: {other:?}"),
    }
}

fn required(mut ceremony: Ceremony) -> Ceremony {
    ceremony.flags = UV_REQUIRED;
    ceremony
}

// ---- tests ----

#[tokio::test]
async fn a_denied_ceremony_never_reaches_the_security_key() {
    let key = Key::new().with_pin();
    let mut h = session(
        &[&key],
        FakePrompter::new(Consent::Deny).with_pins(&[Some(PIN)]),
        true,
    );
    for ceremony in [Ceremony::get_assertion(), Ceremony::make_credential()] {
        let response = h.answer(1, &ceremony.encode()).await;
        assert_eq!(hresult(&response), Hresult::NTE_USER_CANCELLED);
    }
    assert_eq!(key.state().reports, 0, "the key received a packet");
    assert_eq!(h.backend.keys.listed.load(Ordering::SeqCst), 0);
    assert!(h.prompter.pin_asked.lock().expect("pin").is_empty());
}

#[tokio::test]
async fn the_server_hash_reaches_the_key_unchanged_and_its_answer_comes_back_byte_for_byte() {
    let key = Key::new();
    let mut h = unprompted(&[&key], &[]);
    let ceremony = Ceremony::get_assertion().hash_only();
    let response = h.answer(1, &ceremony.encode()).await;

    let payload = payload(&response);
    assert_eq!(payload.response, RESPONSE, "the key's status and map");
    assert_eq!(payload.status, 0);
    assert_eq!(payload.device_info.provider_type, "Hid");
    assert_eq!(payload.device_info.aa_guid, AAGUID);
    assert_eq!(payload.device_info.max_msg_size, 1200);
    assert_eq!(payload.device_info.product, "Fixture Key");

    let map = key.ceremony_map(OperationKind::GetAssertion);
    assert_eq!(
        map[&CborKey::Int(2)],
        CborValue::Bytes(ceremony.hash.clone())
    );
    assert_eq!(
        key.sent(OperationKind::GetAssertion.subcommand()),
        [guarded_map(&ceremony)],
        "without user verification the guard's map goes out as it is"
    );
    assert!(h.prompter.pin_asked.lock().expect("pin").is_empty());
    assert_eq!(h.prompter.done.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_required_pin_inserts_the_auth_param_over_the_server_hash() {
    for ceremony in [
        required(Ceremony::get_assertion().hash_only()),
        required(Ceremony::make_credential()),
    ] {
        let key = Key::new().with_pin();
        let mut h = unprompted(&[&key], &[Some(PIN)]);
        let response = h.answer(1, &ceremony.encode()).await;
        assert_eq!(payload(&response).response, RESPONSE);
        assert_eq!(payload(&response).device_info.uv_retries, RETRIES);

        let (_, param_key, protocol_key) = uv_keys(ceremony.kind);
        let map = key.ceremony_map(ceremony.kind);
        let expected = PinToken::from_bytes(TOKEN.to_vec()).auth_param(&ceremony.hash);
        assert_eq!(map[&CborKey::Int(param_key)], CborValue::Bytes(expected));
        assert_eq!(map[&CborKey::Int(protocol_key)], CborValue::Unsigned(1));
        assert_eq!(
            map[&CborKey::Int(ceremony.kind.client_data_hash_key())],
            CborValue::Bytes(ceremony.hash.clone())
        );
        assert_eq!(
            *h.prompter.pin_asked.lock().expect("pin"),
            [(RP_ID.to_owned(), RETRIES)]
        );
    }
}

#[tokio::test]
async fn a_wrong_pin_asks_again_with_the_lower_retry_count() {
    let key = Key::new().with_pin();
    let mut h = unprompted(&[&key], &[Some("000000"), Some(PIN)]);
    let ceremony = required(Ceremony::get_assertion());
    let response = h.answer(1, &ceremony.encode()).await;
    assert_eq!(payload(&response).response, RESPONSE);
    let asked: Vec<u32> = h
        .prompter
        .pin_asked
        .lock()
        .expect("pin")
        .iter()
        .map(|(_, retries)| *retries)
        .collect();
    assert_eq!(asked, [RETRIES, RETRIES - 1]);
    assert_eq!(key.state().pin_tokens, 2);
}

#[tokio::test]
async fn no_pin_from_the_user_cancels_without_another_command() {
    let key = Key::new().with_pin();
    let mut h = unprompted(&[&key], &[None]);
    let response = h
        .answer(1, &required(Ceremony::get_assertion()).encode())
        .await;
    assert_eq!(hresult(&response), Hresult::NTE_USER_CANCELLED);
    let commands: Vec<u8> = key
        .state()
        .commands
        .iter()
        .map(|message| message[0])
        .collect();
    assert_eq!(
        commands,
        [GET_INFO, CLIENT_PIN],
        "nothing after the PIN question"
    );
    assert_eq!(key.state().pin_tokens, 0);
}

#[tokio::test]
async fn built_in_verification_is_used_when_the_request_prefers_it() {
    let key = Key::new().with_pin().with_built_in_uv();
    let mut h = unprompted(&[&key], &[Some(PIN)]);
    let response = h.answer(1, &Ceremony::get_assertion().encode()).await;
    assert_eq!(payload(&response).response, RESPONSE);
    let map = key.ceremony_map(OperationKind::GetAssertion);
    let options = map[&CborKey::Int(5)].as_map().expect("options");
    assert_eq!(options[&CborKey::text("uv")], CborValue::Bool(true));
    assert!(!map.contains_key(&CborKey::Int(6)), "no pinUvAuthParam");
    assert!(h.prompter.pin_asked.lock().expect("pin").is_empty());
}

#[tokio::test]
async fn a_cancel_while_the_key_waits_for_a_touch_sends_ctaphid_cancel() {
    let key = Key::new().holding();
    let mut h = unprompted(&[&key], &[]);
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    let deadline = Instant::now() + Duration::from_secs(5);
    while h.prompter.touched.lock().expect("touched").is_empty() {
        assert!(Instant::now() < deadline, "no touch notice");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        *h.prompter.touched.lock().expect("touched"),
        [(RP_ID.to_owned(), OperationKind::GetAssertion)],
        "one notice however many keepalives"
    );
    assert_eq!(key.state().cancels, 0);

    assert_eq!(
        hresult(&h.answer(2, &cancel(&CANCELLATION_ID)).await),
        Hresult::S_OK
    );
    assert_eq!(hresult(&h.later(1).await), Hresult::NTE_USER_CANCELLED);
    assert_eq!(key.state().cancels, 1, "the key got CTAPHID_CANCEL");
}

#[tokio::test]
async fn the_users_cancel_from_the_touch_notice_stops_the_key_wait() {
    let key = Key::new().holding();
    let mut h = unprompted(&[&key], &[]);
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    let deadline = Instant::now() + Duration::from_secs(5);
    while h.prompter.cancels.lock().expect("cancels").is_empty() {
        assert!(Instant::now() < deadline, "no touch notice");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(key.state().cancels, 0);

    let cancel = h.prompter.cancels.lock().expect("cancels")[0].clone();
    cancel.cancel();
    assert_eq!(hresult(&h.later(1).await), Hresult::NTE_USER_CANCELLED);
    assert_eq!(key.state().cancels, 1, "the key got CTAPHID_CANCEL");
}

#[tokio::test]
async fn with_several_keys_the_touched_one_signs_and_the_other_is_cancelled() {
    let first = Key::new();
    let second = Key::new();
    let mut h = unprompted(&[&first, &second], &[]);
    let response = h.answer(1, &Ceremony::get_assertion().encode()).await;
    assert_eq!(payload(&response).response, RESPONSE);
    let signed = [&first, &second]
        .iter()
        .filter(|key| !key.sent(0x02).is_empty())
        .count();
    assert_eq!(signed, 1, "one key signs");
    assert!(
        first.state().cancels + second.state().cancels >= 1,
        "the other key is cancelled"
    );
    assert!(!h.prompter.touched.lock().expect("touched").is_empty());
}

#[tokio::test]
async fn without_a_key_the_server_hears_there_is_no_authenticator() {
    let mut h = unprompted(&[], &[]);
    let response = h.answer(1, &Ceremony::get_assertion().encode()).await;
    assert_eq!(
        payload(&response).response,
        [0x2E],
        "CTAP2_ERR_NO_CREDENTIALS"
    );
    let response = h.answer(1, &Ceremony::make_credential().encode()).await;
    assert_eq!(hresult(&response), Hresult::NTE_NOT_FOUND);
}

#[tokio::test]
async fn iuvpaa_is_false_and_the_api_version_is_4() {
    let mut h = unprompted(&[&Key::new()], &[]);
    let version = h
        .answer(1, &command(RpcCommand::ApiVersion, None, None))
        .await;
    assert_eq!(version.payload, 4u32.to_le_bytes());
    let uvpaa = h.answer(1, &command(RpcCommand::Iuvpaa, None, None)).await;
    assert_eq!(uvpaa.payload, 0u32.to_le_bytes());
}

#[tokio::test]
async fn the_authenticator_list_names_the_keys_and_credentials_are_not_listed() {
    let mut h = unprompted(&[&Key::new()], &[]);
    let list = h
        .answer(1, &command(RpcCommand::GetAuthenticatorList, None, None))
        .await;
    assert_eq!(hresult(&list), Hresult::S_OK);
    let entries = decode_all(&list.payload).expect("CBOR");
    let entries = entries.as_array().expect("array");
    assert_eq!(entries.len(), 1);
    let entry = entries[0].as_map().expect("map");
    assert_eq!(
        entry[&CborKey::Int(3)],
        CborValue::Text("Fixture Key".into())
    );
    assert_eq!(entry[&CborKey::Int(5)], CborValue::Bool(false));

    let credentials = command(RpcCommand::GetCredentials, None, Some(RP_ID));
    assert_eq!(
        hresult(&h.answer(1, &credentials).await),
        Hresult::E_NOTIMPL
    );
}

#[tokio::test]
async fn the_pin_and_the_site_stay_out_of_the_log() {
    let log = capture_log(|| async {
        let key = Key::new().with_pin();
        let mut h = unprompted(&[&key], &[Some("000000"), Some(PIN)]);
        h.answer(1, &required(Ceremony::get_assertion()).encode())
            .await;
    })
    .await;
    assert!(
        log.contains("security key"),
        "the capture sees the backend:\n{log}"
    );
    for secret in [PIN, "000000"] {
        assert!(!log.contains(secret), "{secret} leaked:\n{log}");
    }
    for line in log.lines() {
        let level = line.trim_start();
        if level.starts_with("INFO") || level.starts_with("WARN") || level.starts_with("ERROR") {
            assert!(!line.contains(RP_ID), "the rpId above DEBUG: {line}");
        }
    }
}

#[tokio::test]
async fn a_key_that_refuses_to_register_without_its_pin_gets_it() {
    let key = Key::new().with_pin().demanding_the_pin();
    let mut h = unprompted(&[&key], &[Some(PIN)]);
    let ceremony = Ceremony::make_credential();
    let response = h.answer(1, &ceremony.encode()).await;
    assert_eq!(payload(&response).response, RESPONSE);
    let sent = key.sent(OperationKind::MakeCredential.subcommand());
    assert_eq!(sent.len(), 2, "first as sent, then with the PIN");
    assert_eq!(sent[0], guarded_map(&ceremony));
    assert!(has_key(&sent[1], 8) && has_key(&sent[1], 9));
    assert_eq!(h.prompter.pin_asked.lock().expect("pin").len(), 1);
}
