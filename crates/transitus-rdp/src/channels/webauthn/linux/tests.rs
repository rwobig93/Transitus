//! The Linux backend through the real channel pipeline, against virtual security keys: on USB
//! they speak CTAPHID (they reassemble every packet the backend writes), on NFC they answer
//! APDUs; either way they answer CTAP2 commands from a script and record what they received.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ironrdp_rdpewa::pdu::{CborKey, CborValue, RpcCommand, WebAuthnResponsePayload, decode_all};
use sha2::{Digest, Sha256};
use transitus_fido::ble::{self as ble, Assembler, BleDeviceInfo, BleIo};
use transitus_fido::ctap::command::CLIENT_PIN;
use transitus_fido::ctaphid::{HidIo, REPORT_SIZE};
use transitus_fido::hid::HidDeviceInfo;
use transitus_fido::nfc::CardIo;
use transitus_fido::nfc::reader::NfcDeviceInfo;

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

/// A discoverable credential of [`RP_ID`] on a virtual key.
#[derive(Clone)]
struct Stored {
    id: Vec<u8>,
    user_id: Vec<u8>,
    name: &'static str,
}

impl Stored {
    fn new(id: &[u8], user_id: &[u8], name: &'static str) -> Self {
        Self {
            id: id.to_vec(),
            user_id: user_id.to_vec(),
            name,
        }
    }

    fn display_name(&self) -> String {
        self.name.to_uppercase()
    }
}

/// What one key does and what it saw.
struct KeyState {
    product: String,
    client_pin: Option<bool>,
    built_in_uv: bool,
    /// Offers `authenticatorCredentialManagement` (`credMgmt` and `pinUvAuthToken`).
    cred_mgmt: bool,
    credentials: Vec<Stored>,
    /// The rest of an enumeration in progress.
    enumerating: VecDeque<Stored>,
    retries: u32,
    /// Answers a wrong PIN with the block that lasts until the key is unplugged.
    pin_auth_blocked: bool,
    /// Holds MakeCredential and GetAssertion with "user presence needed" until CANCEL.
    hold: bool,
    /// Refuses MakeCredential without pinUvAuthParam (CTAP 2.0 with a PIN set).
    demand_pin: bool,
    holding: bool,
    outgoing: VecDeque<[u8; REPORT_SIZE]>,
    incoming: Option<(u8, usize, Vec<u8>)>,
    /// Every report (USB), APDU (NFC) or fragment (BLE) sent to the key.
    reports: usize,
    /// Every CTAP2 command (command byte, then CBOR).
    commands: Vec<Vec<u8>>,
    cancels: usize,
    /// Every PIN token asked of the key.
    pin_tokens: usize,
    /// The revision written to fidoServiceRevisionBitfield over BLE.
    ble_revision: Option<u8>,
}

#[derive(Clone)]
struct Key(Arc<Mutex<KeyState>>);

impl Key {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(KeyState {
            product: "Fixture Key".to_owned(),
            client_pin: None,
            built_in_uv: false,
            cred_mgmt: false,
            credentials: Vec::new(),
            enumerating: VecDeque::new(),
            retries: RETRIES,
            pin_auth_blocked: false,
            hold: false,
            demand_pin: false,
            holding: false,
            outgoing: VecDeque::new(),
            incoming: None,
            reports: 0,
            commands: Vec::new(),
            cancels: 0,
            pin_tokens: 0,
            ble_revision: None,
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

    /// Offers credential management and holds `credentials` for [`RP_ID`].
    fn with_credentials(self, credentials: &[Stored]) -> Self {
        {
            let mut state = self.state();
            state.cred_mgmt = true;
            state.credentials = credentials.to_vec();
        }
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

fn text(text: &str) -> CborValue {
    CborValue::Text(text.to_owned())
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
        if self.cred_mgmt {
            options.push((CborKey::text("credMgmt"), CborValue::Bool(true)));
            options.push((CborKey::text("pinUvAuthToken"), CborValue::Bool(true)));
        }
        let version = if self.cred_mgmt {
            "FIDO_2_1"
        } else {
            "FIDO_2_0"
        };
        let mut info = vec![0x00];
        info.extend(cbor(vec![
            (CborKey::Int(1), CborValue::Array(vec![text(version)])),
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

    /// One enumerated credential: status OK, user, descriptor and (first) the total.
    fn enumerated(credential: &Stored, total: Option<usize>) -> Vec<u8> {
        let mut entries = vec![
            (
                CborKey::Int(6),
                CborValue::Map(BTreeMap::from([
                    (
                        CborKey::text("id"),
                        CborValue::Bytes(credential.user_id.clone()),
                    ),
                    (CborKey::text("name"), text(credential.name)),
                    (
                        CborKey::text("displayName"),
                        text(&credential.display_name()),
                    ),
                ])),
            ),
            (
                CborKey::Int(7),
                CborValue::Map(BTreeMap::from([
                    (CborKey::text("id"), CborValue::Bytes(credential.id.clone())),
                    (CborKey::text("type"), text("public-key")),
                ])),
            ),
        ];
        if let Some(total) = total {
            entries.push((
                CborKey::Int(9),
                CborValue::Unsigned(u64::try_from(total).expect("count")),
            ));
        }
        let mut answer = vec![0x00];
        answer.extend(cbor(entries));
        answer
    }

    /// `authenticatorCredentialManagement`: enumerateCredentialsBegin checks the
    /// pinUvAuthParam against [`TOKEN`] and the site hash against [`RP_ID`].
    fn credential_management(&mut self, request: &[u8]) -> Vec<u8> {
        let map = decode_all(request)
            .and_then(CborValue::into_map)
            .expect("credential management map");
        match map.get(&CborKey::Int(1)).and_then(|sub| sub.as_u64().ok()) {
            Some(4) => {
                let params = map.get(&CborKey::Int(2)).expect("subCommandParams");
                let mut message = vec![0x04];
                message.extend(encode_ctap(params));
                let expected = PinToken::from_bytes(TOKEN.to_vec()).auth_param(&message);
                if map.get(&CborKey::Int(4)) != Some(&CborValue::Bytes(expected))
                    || map.get(&CborKey::Int(3)) != Some(&CborValue::Unsigned(1))
                {
                    // CTAP2_ERR_PIN_AUTH_INVALID
                    return vec![0x33];
                }
                let hash = params
                    .as_map()
                    .ok()
                    .and_then(|params| params.get(&CborKey::Int(1)))
                    .and_then(|hash| hash.as_bytes().ok());
                if hash != Some(&Sha256::digest(RP_ID.as_bytes())[..])
                    || self.credentials.is_empty()
                {
                    return vec![NO_CREDENTIALS];
                }
                self.enumerating = self.credentials.iter().skip(1).cloned().collect();
                Self::enumerated(&self.credentials[0], Some(self.credentials.len()))
            }
            Some(5) => match self.enumerating.pop_front() {
                Some(credential) => Self::enumerated(&credential, None),
                // CTAP2_ERR_NOT_ALLOWED
                None => vec![0x30],
            },
            _ => vec![0x01],
        }
    }

    /// The answer to a CTAP2 message; `None` while a held command waits for CANCEL.
    fn ctap(&mut self, data: Vec<u8>) -> Option<Vec<u8>> {
        self.commands.push(data.clone());
        match data.first() {
            Some(&GET_INFO) => Some(self.info()),
            Some(&CLIENT_PIN) => {
                let mut answer = vec![0x00];
                answer.extend(cbor(vec![(
                    CborKey::Int(3),
                    CborValue::Unsigned(u64::from(self.retries)),
                )]));
                Some(answer)
            }
            Some(0x0A) => Some(self.credential_management(&data[1..])),
            Some(0x0B) => Some(vec![0x00]),
            Some(0x01) if self.demand_pin && !has_key(&data[1..], 8) => Some(vec![0x36]),
            Some(0x01 | 0x02) if self.hold => {
                self.holding = true;
                None
            }
            Some(0x01 | 0x02) => Some(RESPONSE.to_vec()),
            _ => Some(vec![0x01]),
        }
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
                if let Some(answer) = self.ctap(data) {
                    self.reply(CBOR, &answer);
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

/// A virtual key on an NFC reader: the FIDO applet answers SELECT, chained NFCCTAP_MSG APDUs
/// carry the CTAP2 message.
struct CardKey {
    key: Key,
    chained: Vec<u8>,
}

impl CardIo for CardKey {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, FidoError> {
        let mut state = self.key.state();
        state.reports += 1;
        let ok = |mut data: Vec<u8>| {
            data.extend_from_slice(&[0x90, 0x00]);
            Ok(data)
        };
        match apdu {
            [0x00, 0xA4, 0x04, 0x00, 0x08, aid @ ..]
                if aid.starts_with(&transitus_fido::nfc::FIDO_AID) =>
            {
                ok(b"FIDO_2_0".to_vec())
            }
            [cla, 0x10, 0x00, 0x00, length, rest @ ..] => {
                self.chained
                    .extend_from_slice(&rest[..usize::from(*length)]);
                if cla & 0x10 != 0 {
                    return ok(Vec::new());
                }
                let message = std::mem::take(&mut self.chained);
                // CTAP2_ERR_USER_ACTION_TIMEOUT: an NFC key never holds a command here.
                ok(state
                    .ctap(message)
                    .unwrap_or_else(|| vec![USER_ACTION_TIMEOUT]))
            }
            // SW_INS_NOT_SUPPORTED
            _ => Ok(vec![0x6D, 0x00]),
        }
    }
}

/// The fragment size of a virtual BLE key: the smallest allowed, so most messages are split.
const BLE_FRAGMENT: usize = 20;

/// A virtual key over BLE: it offers U2F 1.2 and FIDO2, puts the MSG and CANCEL frames written
/// to its control point together and notifies its answers in fragments.
struct BleKey {
    key: Key,
    assembler: Assembler,
    outgoing: VecDeque<Vec<u8>>,
}

impl BleIo for BleKey {
    fn read_control_point_length(&mut self) -> Result<Vec<u8>, FidoError> {
        Ok(u16::try_from(BLE_FRAGMENT)
            .expect("small")
            .to_be_bytes()
            .to_vec())
    }

    fn read_service_revision(&mut self) -> Result<Vec<u8>, FidoError> {
        Ok(vec![0x40 | ble::REVISION_FIDO2])
    }

    fn write_service_revision(&mut self, revision: u8) -> Result<(), FidoError> {
        self.key.state().ble_revision = Some(revision);
        Ok(())
    }

    fn write_control_point(&mut self, fragment: &[u8]) -> Result<(), FidoError> {
        let message = self.assembler.push(fragment)?;
        let answer = {
            let mut state = self.key.state();
            state.reports += 1;
            match message {
                Some((ble::cmd::MSG, data)) => state.ctap(data),
                Some((ble::cmd::CANCEL, _)) => {
                    state.cancels += 1;
                    // CTAP2_ERR_KEEPALIVE_CANCEL answers the held request.
                    std::mem::take(&mut state.holding).then(|| vec![0x2D])
                }
                _ => None,
            }
        };
        if let Some(answer) = answer {
            self.outgoing
                .extend(ble::fragments(ble::cmd::MSG, &answer, BLE_FRAGMENT)?);
        }
        Ok(())
    }

    fn receive_status(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, FidoError> {
        if let Some(fragment) = self.outgoing.pop_front() {
            return Ok(Some(fragment));
        }
        let holding = self.key.state().holding;
        std::thread::sleep(timeout.min(Duration::from_millis(2)));
        Ok(holding.then(|| vec![ble::cmd::KEEPALIVE, 0x00, 0x01, 0x02]))
    }
}

/// The connected virtual keys.
#[derive(Default)]
struct Keys {
    keys: Vec<Key>,
    nfc: Vec<Key>,
    listed: AtomicUsize,
    ble: Vec<Key>,
    /// BlueZ answers (there is a system bus and bluetoothd).
    bluetooth: bool,
    /// The BLE keys are connected already.
    ble_connected: bool,
    /// Every token asked for over a channel.
    channel_tokens: Mutex<Vec<String>>,
    /// The key the last channel was opened to, which a token is asked of.
    opened: Mutex<Option<Key>>,
}

impl Keys {
    fn of(keys: &[&Key]) -> Self {
        Self::with_nfc(keys, &[])
    }

    fn with_nfc(keys: &[&Key], nfc: &[&Key]) -> Self {
        Self {
            keys: keys.iter().map(|key| (*key).clone()).collect(),
            nfc: nfc.iter().map(|key| (*key).clone()).collect(),
            ble: Vec::new(),
            bluetooth: true,
            ble_connected: true,
            listed: AtomicUsize::new(0),
            channel_tokens: Mutex::default(),
            opened: Mutex::default(),
        }
    }

    fn with_ble(keys: &[&Key], nfc: &[&Key], ble: &[&Key]) -> Self {
        Self {
            ble: ble.iter().map(|key| (*key).clone()).collect(),
            ..Self::with_nfc(keys, nfc)
        }
    }

    /// No system bus or no bluetoothd: listing BLE keys fails.
    fn without_bluetooth(self) -> Self {
        Self {
            bluetooth: false,
            ..self
        }
    }

    /// The BLE keys are paired but not connected.
    fn ble_disconnected(self) -> Self {
        Self {
            ble_connected: false,
            ..self
        }
    }

    fn key(&self, path: &str) -> Result<&Key, FidoError> {
        path.strip_prefix("/dev/hidraw")
            .and_then(|index| index.parse::<usize>().ok())
            .and_then(|index| self.keys.get(index))
            .ok_or(FidoError::NoDevice)
    }

    fn channel_tokens(&self) -> Vec<String> {
        self.channel_tokens.lock().expect("tokens").clone()
    }

    /// `key`, remembered as the one the next token is asked of.
    fn opening(&self, key: &Key) -> Key {
        *self.opened.lock().expect("opened") = Some(key.clone());
        key.clone()
    }
}

impl SecurityKeys for Keys {
    type Io = KeyIo;
    type Card = CardKey;
    type Ble = BleKey;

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
        Ok(KeyIo(self.opening(self.key(path)?)))
    }

    fn list_nfc(&self) -> Result<Vec<NfcDeviceInfo>, FidoError> {
        Ok((0..self.nfc.len())
            .map(|index| NfcDeviceInfo {
                reader: format!("Reader {index}"),
            })
            .collect())
    }

    fn open_nfc(&self, reader: &str) -> Result<CardKey, FidoError> {
        let key = reader
            .strip_prefix("Reader ")
            .and_then(|index| index.parse::<usize>().ok())
            .and_then(|index| self.nfc.get(index))
            .ok_or(FidoError::NoDevice)?;
        Ok(CardKey {
            key: self.opening(key),
            chained: Vec::new(),
        })
    }

    fn list_ble(&self) -> Result<Vec<BleDeviceInfo>, FidoError> {
        if !self.bluetooth {
            return Err(FidoError::Backend("BlueZ: no system bus".into()));
        }
        Ok(self
            .ble
            .iter()
            .enumerate()
            .map(|(index, key)| BleDeviceInfo {
                path: format!("/org/bluez/hci0/dev_{index}"),
                address: format!("C0:FF:EE:00:00:{index:02X}"),
                name: format!("{} (BLE)", key.state().product),
                connected: self.ble_connected,
            })
            .collect())
    }

    fn open_ble(&self, path: &str, _limits: Limits<'_>) -> Result<BleKey, FidoError> {
        let key = path
            .strip_prefix("/org/bluez/hci0/dev_")
            .and_then(|index| index.parse::<usize>().ok())
            .and_then(|index| self.ble.get(index))
            .ok_or(FidoError::NoDevice)?;
        Ok(BleKey {
            key: self.opening(key),
            assembler: Assembler::default(),
            outgoing: VecDeque::new(),
        })
    }

    /// The real exchange is tested in `transitus-fido`; here the PIN maps to [`TOKEN`], and a
    /// wrong one costs the key last opened a retry.
    fn channel_token(
        &self,
        _channel: &mut dyn CtapChannel,
        pin: &str,
        request: TokenRequest<'_>,
        _limits: Limits<'_>,
    ) -> Result<PinToken, FidoError> {
        self.channel_tokens
            .lock()
            .expect("tokens")
            .push(format!("{request:?}"));
        let key = self.opened.lock().expect("opened").clone();
        let mut state = key.as_ref().expect("an opened key").state();
        state.pin_tokens += 1;
        if pin == PIN {
            state.retries = RETRIES;
            Ok(PinToken::from_bytes(TOKEN.to_vec()))
        } else {
            state.retries -= 1;
            Err(if state.pin_auth_blocked {
                FidoError::PinAuthBlocked
            } else {
                FidoError::PinInvalid
            })
        }
    }
}

fn session_with(keys: Keys, prompter: FakePrompter, prompt: bool) -> Harness<HidBackend<Keys>> {
    Harness::with_prompter(
        HidBackend::with_keys(keys),
        prompter,
        prompt,
        FakeSites::new(true),
    )
}

fn session(keys: &[&Key], prompter: FakePrompter, prompt: bool) -> Harness<HidBackend<Keys>> {
    session_with(Keys::of(keys), prompter, prompt)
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

/// The entries of a GET_CREDENTIALS answer.
fn listed(response: &ironrdp_rdpewa::pdu::RdpewaResponse) -> Vec<BTreeMap<CborKey, CborValue>> {
    assert_eq!(hresult(response), Hresult::S_OK);
    decode_all(&response.payload)
        .expect("CBOR")
        .as_array()
        .expect("an array")
        .iter()
        .map(|entry| entry.as_map().expect("a map").clone())
        .collect()
}

fn get_credentials(rp_id: Option<&str>) -> Vec<u8> {
    command(RpcCommand::GetCredentials, None, rp_id)
}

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
        assert_eq!(
            *h.prompter.pin_purposes.lock().expect("purposes"),
            [PinPurpose::Ceremony]
        );
        assert_eq!(
            h.backend.keys.channel_tokens(),
            ["Default"],
            "a USB key gives its token over the open channel too"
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
async fn a_temporary_block_is_answered_with_its_own_status() {
    let key = Key::new().with_pin();
    key.state().pin_auth_blocked = true;
    let mut h = unprompted(&[&key], &[Some("000000"), Some(PIN)]);
    let response = h
        .answer(1, &required(Ceremony::get_assertion()).encode())
        .await;
    assert_eq!(payload(&response).response, [0x34]);
    assert_eq!(h.prompter.pin_asked.lock().expect("pin").len(), 1);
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
async fn the_authenticator_list_names_the_usb_keys_then_the_nfc_keys() {
    let mut h = session_with(
        Keys::with_nfc(&[&Key::new()], &[&Key::new()]),
        FakePrompter::new(Consent::Deny),
        false,
    );
    let list = h
        .answer(1, &command(RpcCommand::GetAuthenticatorList, None, None))
        .await;
    assert_eq!(hresult(&list), Hresult::S_OK);
    let entries = decode_all(&list.payload).expect("CBOR");
    let entries = entries.as_array().expect("array");
    assert_eq!(entries.len(), 2);
    let names: Vec<_> = entries
        .iter()
        .map(|entry| entry.as_map().expect("map")[&CborKey::Int(3)].clone())
        .collect();
    assert_eq!(names, [text("Fixture Key"), text("Security key")]);
    let entry = entries[0].as_map().expect("map");
    assert_eq!(entry[&CborKey::Int(5)], CborValue::Bool(false));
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

fn alice() -> Stored {
    Stored::new(b"credential-alice", b"user-alice", "alice@example.com")
}

fn bob() -> Stored {
    Stored::new(b"credential-bob", b"user-bob", "bob@example.com")
}

#[tokio::test]
async fn get_credentials_lists_the_sites_credentials_after_the_pin() {
    let key = Key::new().with_pin().with_credentials(&[alice(), bob()]);
    let mut h = unprompted(&[&key], &[Some(PIN)]);
    let entries = listed(&h.answer(1, &get_credentials(Some(RP_ID))).await);

    assert_eq!(entries.len(), 2);
    for (entry, stored) in entries.iter().zip([alice(), bob()]) {
        let user = BTreeMap::from([
            (
                CborKey::text("id"),
                CborValue::Bytes(stored.user_id.clone()),
            ),
            (CborKey::text("name"), text(stored.name)),
            (CborKey::text("displayName"), text(&stored.display_name())),
        ]);
        let expected = BTreeMap::from([
            (CborKey::Int(0), CborValue::Unsigned(4)),
            (CborKey::Int(1), CborValue::Bytes(stored.id.clone())),
            (
                CborKey::Int(2),
                CborValue::Map(BTreeMap::from([(CborKey::text("id"), text(RP_ID))])),
            ),
            (CborKey::Int(3), CborValue::Map(user)),
            (CborKey::Int(4), CborValue::Bool(true)),
            (CborKey::Int(5), CborValue::Bool(false)),
            (CborKey::Int(6), text("Fixture Key")),
            (CborKey::Int(7), CborValue::Bytes(Vec::new())),
            (CborKey::Int(8), CborValue::Bool(false)),
            (CborKey::Int(9), CborValue::Unsigned(1)),
        ]);
        assert_eq!(*entry, expected);
    }
    assert_eq!(
        *h.prompter.pin_asked.lock().expect("pin"),
        [(RP_ID.to_owned(), RETRIES)]
    );
    assert_eq!(
        h.backend.keys.channel_tokens(),
        [format!(
            "{:?}",
            TokenRequest::Permissions {
                permissions: 0x04,
                rp_id: Some(RP_ID)
            }
        )],
        "a token for credential management of this site only"
    );
    assert_eq!(key.sent(0x0A).len(), 2, "begin, then one getNext");
    assert_eq!(h.prompter.done.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn keys_without_credential_management_or_a_pin_list_nothing_and_ask_nothing() {
    let no_management = Key::new().with_pin();
    let no_pin = Key::new().with_credentials(&[alice()]);
    let mut h = unprompted(&[&no_management, &no_pin], &[Some(PIN)]);
    let entries = listed(&h.answer(1, &get_credentials(Some(RP_ID))).await);
    assert!(entries.is_empty());
    assert!(h.prompter.pin_asked.lock().expect("pin").is_empty());
    for key in [&no_management, &no_pin] {
        assert!(key.sent(0x0A).is_empty());
        assert!(key.sent(CLIENT_PIN).is_empty());
    }
}

#[tokio::test]
async fn a_declined_listing_pin_lists_nothing_and_is_not_asked_again() {
    let key = Key::new().with_pin().with_credentials(&[alice()]);
    let mut h = unprompted(&[&key], &[None, Some(PIN)]);
    assert!(listed(&h.answer(1, &get_credentials(Some(RP_ID))).await).is_empty());
    let commands = key.state().commands.len();

    assert!(listed(&h.answer(1, &get_credentials(Some(RP_ID))).await).is_empty());
    assert_eq!(h.prompter.pin_asked.lock().expect("pin").len(), 1);
    assert_eq!(
        key.state().commands.len(),
        commands,
        "the key is left alone"
    );
    assert!(h.backend.keys.channel_tokens().is_empty());
}

#[tokio::test]
async fn a_wrong_listing_pin_asks_again() {
    let key = Key::new().with_pin().with_credentials(&[alice()]);
    let mut h = unprompted(&[&key], &[Some("000000"), Some(PIN)]);
    let entries = listed(&h.answer(1, &get_credentials(Some(RP_ID))).await);
    assert_eq!(entries.len(), 1);
    assert_eq!(h.prompter.pin_asked.lock().expect("pin").len(), 2);
    assert_eq!(
        *h.prompter.pin_purposes.lock().expect("purposes"),
        [PinPurpose::Listing; 2]
    );
    assert_eq!(h.backend.keys.channel_tokens().len(), 2);
}

#[tokio::test]
async fn a_site_without_credentials_and_a_request_without_a_site_list_nothing() {
    let key = Key::new().with_pin().with_credentials(&[]);
    let mut h = unprompted(&[&key], &[Some(PIN)]);
    assert!(listed(&h.answer(1, &get_credentials(Some(RP_ID))).await).is_empty());
    assert_eq!(key.sent(0x0A).len(), 1);

    let untouched = Key::new().with_pin().with_credentials(&[alice()]);
    let mut h = unprompted(&[&untouched], &[Some(PIN)]);
    assert!(listed(&h.answer(1, &get_credentials(None)).await).is_empty());
    assert_eq!(untouched.state().reports, 0);
}

#[tokio::test]
async fn get_credentials_while_a_ceremony_runs_lists_nothing() {
    let key = Key::new().holding().with_pin().with_credentials(&[alice()]);
    let mut h = unprompted(&[&key], &[Some(PIN)]);
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    let deadline = Instant::now() + Duration::from_secs(5);
    while !key.state().holding {
        assert!(
            Instant::now() < deadline,
            "the ceremony never reached the key"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    assert!(listed(&h.answer(2, &get_credentials(Some(RP_ID))).await).is_empty());
    assert!(key.sent(0x0A).is_empty());
    assert!(h.prompter.pin_asked.lock().expect("pin").is_empty());

    assert_eq!(
        hresult(&h.answer(2, &cancel(&CANCELLATION_ID)).await),
        Hresult::S_OK
    );
    assert_eq!(hresult(&h.later(1).await), Hresult::NTE_USER_CANCELLED);
}

#[tokio::test]
async fn the_credentials_and_pin_stay_out_of_the_log() {
    let log = capture_log(|| async {
        let key = Key::new().with_pin().with_credentials(&[alice()]);
        let mut h = unprompted(&[&key], &[Some(PIN)]);
        h.answer(1, &get_credentials(Some(RP_ID))).await;
    })
    .await;
    assert!(
        log.contains("security key"),
        "the capture sees the backend:\n{log}"
    );
    for secret in [PIN, "alice", "credential-alice", "user-alice"] {
        assert!(!log.contains(secret), "{secret} leaked:\n{log}");
    }
}

#[tokio::test]
async fn without_a_usb_key_the_nfc_key_on_the_reader_signs() {
    let card = Key::new();
    let mut h = session_with(
        Keys::with_nfc(&[], &[&card]),
        FakePrompter::new(Consent::Deny),
        false,
    );
    let ceremony = Ceremony::get_assertion().hash_only();
    let payload = payload(&h.answer(1, &ceremony.encode()).await);
    assert_eq!(payload.response, RESPONSE);
    assert_eq!(payload.device_info.provider_type, "Nfc");
    assert_eq!(payload.device_info.transports, 2);
    assert_eq!(payload.device_info.aa_guid, AAGUID);
    assert_eq!(
        card.sent(OperationKind::GetAssertion.subcommand()),
        [guarded_map(&ceremony)]
    );
}

#[tokio::test]
async fn an_nfc_key_gets_its_pin_token_over_the_card() {
    let card = Key::new().with_pin();
    let mut h = session_with(
        Keys::with_nfc(&[], &[&card]),
        FakePrompter::new(Consent::Deny).with_pins(&[Some(PIN)]),
        false,
    );
    let ceremony = required(Ceremony::get_assertion());
    assert_eq!(
        payload(&h.answer(1, &ceremony.encode()).await).response,
        RESPONSE
    );
    let map = card.ceremony_map(OperationKind::GetAssertion);
    let expected = PinToken::from_bytes(TOKEN.to_vec()).auth_param(&ceremony.hash);
    assert_eq!(map[&CborKey::Int(6)], CborValue::Bytes(expected));
    assert_eq!(h.backend.keys.channel_tokens(), ["Default"]);
    assert_eq!(card.state().pin_tokens, 1, "asked of the card");
}

#[tokio::test]
async fn a_usb_key_is_used_before_an_nfc_key() {
    let usb = Key::new();
    let card = Key::new();
    let mut h = session_with(
        Keys::with_nfc(&[&usb], &[&card]),
        FakePrompter::new(Consent::Deny),
        false,
    );
    let response = h.answer(1, &Ceremony::get_assertion().encode()).await;
    assert_eq!(payload(&response).device_info.provider_type, "Hid");
    assert_eq!(usb.sent(0x02).len(), 1);
    assert_eq!(card.state().reports, 0, "the card is not touched");
}

#[tokio::test]
async fn nfc_credentials_are_listed_with_the_nfc_transport() {
    let usb = Key::new().with_pin().with_credentials(&[alice()]);
    let card = Key::new().with_pin().with_credentials(&[bob()]);
    let mut h = session_with(
        Keys::with_nfc(&[&usb], &[&card]),
        FakePrompter::new(Consent::Deny).with_pins(&[Some(PIN), Some(PIN)]),
        false,
    );
    let entries = listed(&h.answer(1, &get_credentials(Some(RP_ID))).await);
    let found: Vec<_> = entries
        .iter()
        .map(|entry| {
            (
                entry[&CborKey::Int(1)].clone(),
                entry[&CborKey::Int(6)].clone(),
                entry[&CborKey::Int(9)].clone(),
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            (
                CborValue::Bytes(alice().id),
                text("Fixture Key"),
                CborValue::Unsigned(1)
            ),
            (
                CborValue::Bytes(bob().id),
                text("Security key"),
                CborValue::Unsigned(2)
            ),
        ]
    );
    assert_eq!(
        h.prompter.pin_asked.lock().expect("pin").len(),
        2,
        "one PIN per key"
    );
}

#[tokio::test]
async fn without_usb_or_nfc_keys_the_paired_ble_key_signs() {
    let key = Key::new();
    let mut h = session_with(
        Keys::with_ble(&[], &[], &[&key]),
        FakePrompter::new(Consent::Deny),
        false,
    );
    let ceremony = Ceremony::get_assertion().hash_only();
    let payload = payload(&h.answer(1, &ceremony.encode()).await);
    assert_eq!(payload.response, RESPONSE);
    assert_eq!(payload.device_info.provider_type, "Ble");
    assert_eq!(payload.device_info.transports, 4);
    assert_eq!(payload.device_info.product, "Fixture Key (BLE)");
    assert_eq!(payload.device_info.aa_guid, AAGUID);
    assert_eq!(
        key.sent(OperationKind::GetAssertion.subcommand()),
        [guarded_map(&ceremony)]
    );
    assert_eq!(key.state().ble_revision, Some(0x20), "FIDO2 selected");
}

#[tokio::test]
async fn a_ble_key_gets_its_pin_token_over_the_link() {
    let key = Key::new().with_pin();
    let mut h = session_with(
        Keys::with_ble(&[], &[], &[&key]),
        FakePrompter::new(Consent::Deny).with_pins(&[Some(PIN)]),
        false,
    );
    let ceremony = required(Ceremony::get_assertion());
    assert_eq!(
        payload(&h.answer(1, &ceremony.encode()).await).response,
        RESPONSE
    );
    let map = key.ceremony_map(OperationKind::GetAssertion);
    let expected = PinToken::from_bytes(TOKEN.to_vec()).auth_param(&ceremony.hash);
    assert_eq!(map[&CborKey::Int(6)], CborValue::Bytes(expected));
    assert_eq!(h.backend.keys.channel_tokens(), ["Default"]);
    assert_eq!(key.state().pin_tokens, 1, "asked of the BLE key");
}

#[tokio::test]
async fn usb_and_nfc_keys_are_used_before_a_ble_key() {
    let usb = Key::new();
    let ble = Key::new();
    let mut h = session_with(
        Keys::with_ble(&[&usb], &[], &[&ble]),
        FakePrompter::new(Consent::Deny),
        false,
    );
    let response = h.answer(1, &Ceremony::get_assertion().encode()).await;
    assert_eq!(payload(&response).device_info.provider_type, "Hid");

    let card = Key::new();
    let mut h = session_with(
        Keys::with_ble(&[], &[&card], &[&ble]),
        FakePrompter::new(Consent::Deny),
        false,
    );
    let response = h.answer(1, &Ceremony::get_assertion().encode()).await;
    assert_eq!(payload(&response).device_info.provider_type, "Nfc");
    assert_eq!(ble.state().reports, 0, "the BLE key is not touched");
}

#[tokio::test]
async fn the_authenticator_list_names_usb_nfc_then_ble_keys() {
    let mut h = session_with(
        Keys::with_ble(&[&Key::new()], &[&Key::new()], &[&Key::new()]),
        FakePrompter::new(Consent::Deny),
        false,
    );
    let list = h
        .answer(1, &command(RpcCommand::GetAuthenticatorList, None, None))
        .await;
    assert_eq!(hresult(&list), Hresult::S_OK);
    let names: Vec<_> = decode_all(&list.payload)
        .expect("CBOR")
        .as_array()
        .expect("array")
        .iter()
        .map(|entry| entry.as_map().expect("map")[&CborKey::Int(3)].clone())
        .collect();
    assert_eq!(
        names,
        [
            text("Fixture Key"),
            text("Security key"),
            text("Fixture Key (BLE)")
        ]
    );
}

#[tokio::test]
async fn without_bluetooth_usb_and_nfc_keys_are_still_listed_and_used() {
    let mut h = session_with(
        Keys::with_ble(&[&Key::new()], &[&Key::new()], &[&Key::new()]).without_bluetooth(),
        FakePrompter::new(Consent::Deny),
        false,
    );
    let list = h
        .answer(1, &command(RpcCommand::GetAuthenticatorList, None, None))
        .await;
    assert_eq!(hresult(&list), Hresult::S_OK);
    assert_eq!(
        decode_all(&list.payload)
            .expect("CBOR")
            .as_array()
            .expect("array")
            .len(),
        2
    );

    let card = Key::new();
    let mut h = session_with(
        Keys::with_ble(&[], &[&card], &[&Key::new()]).without_bluetooth(),
        FakePrompter::new(Consent::Deny),
        false,
    );
    let response = h.answer(1, &Ceremony::get_assertion().encode()).await;
    assert_eq!(payload(&response).device_info.provider_type, "Nfc");

    let mut h = session_with(
        Keys::with_ble(&[], &[], &[&Key::new()]).without_bluetooth(),
        FakePrompter::new(Consent::Deny),
        false,
    );
    let response = h.answer(1, &Ceremony::get_assertion().encode()).await;
    assert_eq!(
        payload(&response).response,
        [0x2E],
        "no authenticator, not a failure"
    );
}

#[tokio::test]
async fn a_cancel_while_the_ble_key_waits_for_a_touch_sends_the_ble_cancel() {
    let key = Key::new().holding();
    let mut h = session_with(
        Keys::with_ble(&[], &[], &[&key]),
        FakePrompter::new(Consent::Deny),
        false,
    );
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    let deadline = Instant::now() + Duration::from_secs(5);
    while h.prompter.touched.lock().expect("touched").is_empty() {
        assert!(Instant::now() < deadline, "no touch notice");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(key.state().cancels, 0);

    assert_eq!(
        hresult(&h.answer(2, &cancel(&CANCELLATION_ID)).await),
        Hresult::S_OK
    );
    assert_eq!(hresult(&h.later(1).await), Hresult::NTE_USER_CANCELLED);
    assert_eq!(key.state().cancels, 1, "the key got the BLE CANCEL");
}

#[tokio::test]
async fn ble_credentials_are_listed_only_from_a_connected_key() {
    let key = Key::new().with_pin().with_credentials(&[alice()]);
    let mut h = session_with(
        Keys::with_ble(&[], &[], &[&key]),
        FakePrompter::new(Consent::Deny).with_pins(&[Some(PIN)]),
        false,
    );
    let entries = listed(&h.answer(1, &get_credentials(Some(RP_ID))).await);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0][&CborKey::Int(1)], CborValue::Bytes(alice().id));
    assert_eq!(entries[0][&CborKey::Int(6)], text("Fixture Key (BLE)"));
    assert_eq!(entries[0][&CborKey::Int(9)], CborValue::Unsigned(4));

    let asleep = Key::new().with_pin().with_credentials(&[alice()]);
    let mut h = session_with(
        Keys::with_ble(&[], &[], &[&asleep]).ble_disconnected(),
        FakePrompter::new(Consent::Deny).with_pins(&[Some(PIN)]),
        false,
    );
    assert!(listed(&h.answer(1, &get_credentials(Some(RP_ID))).await).is_empty());
    assert_eq!(asleep.state().reports, 0, "a listing does not wake the key");
    assert!(h.prompter.pin_asked.lock().expect("pin").is_empty());
}
