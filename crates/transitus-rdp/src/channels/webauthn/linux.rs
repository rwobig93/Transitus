//! The Linux backend: the server's CTAP2 requests go to a security key over USB (CTAPHID), NFC
//! (a PC/SC reader) or Bluetooth Low Energy (BlueZ).
//!
//! Linux has no WebAuthn service, so the client talks to the key itself, as FreeRDP does with
//! libfido2. The key gets the guard's re-encoded CTAP map with the server's clientDataHash
//! unchanged, so hosts that send only the hash work; the key's CTAP status and response map go
//! back unchanged inside the MS-RDPEWA answer. There is no platform authenticator.
//!
//! A ceremony runs on tokio's blocking pool (HID reads and APDU exchanges block until the key
//! answers or is touched):
//!
//! 1. the key: the USB keys connected (several are narrowed to the one the user touches, with the
//!    prompter's touch notice), or when there is none, the first NFC key lying on a reader, or
//!    when there is none either, the first paired BLE key that connects; none at all answers "no
//!    authenticator" (`CTAP2_ERR_NO_CREDENTIALS` for GetAssertion, `NTE_NOT_FOUND` for
//!    MakeCredential);
//! 2. `authenticatorGetInfo`: built-in user verification, PIN, message size, AAGUID;
//! 3. user verification: the key's own (`uv` option) when the request requires or prefers it and
//!    the key has it; otherwise, when the request requires it (or demands the PIN) and the key
//!    has a PIN, the PIN from the prompter, turned into `pinUvAuthParam` over the server's
//!    clientDataHash (PIN/UV auth protocol 1); a wrong PIN asks again while retries are left.
//!    A key whose own verification fails, or a CTAP 2.0 key that refuses to register without
//!    its PIN, gets the PIN the same way;
//! 4. the command, with the touch notice on the key's first "user presence needed" KEEPALIVE
//!    (an NFC key on the reader is present already).
//!
//! GET_CREDENTIALS lists the site's discoverable credentials of every key that offers credential
//! management and has a PIN, after the user enters that PIN (a key lists them only with a token
//! for the `cm` permission); a BLE key is asked only while it is connected, a listing does not
//! wake one. It is one at a time and never while a ceremony runs; a ceremony that starts stops
//! it. A PIN question the user declines answers an empty list and is not asked
//! again for a listing in this session.
//!
//! A cancel (the server's, the connection's or the session's) sends CTAPHID_CANCEL or the BLE
//! CANCEL frame (NFC has none: the exchange stops before its next APDU) and dismisses an open PIN question. The PIN lives in
//! a [`Secret`] only until it is exchanged for a token, and the token only for the ceremony;
//! neither is logged, nor are credential or user ids and names.
//!
//! Device access needs read and write on `/dev/hidraw*` (systemd's `70-uaccess` rule grants it
//! for FIDO keys), for NFC a running pcscd, and for BLE bluetoothd on the system bus with the
//! key paired in the desktop's Bluetooth settings. Without pcscd or bluetoothd those transports
//! simply list no keys.

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use ironrdp_rdpewa::pdu::{
    CborKey, CborValue, DeviceInfo, RdpewaRequest, RdpewaResponse, RpcCommand,
    WebAuthnResponsePayload, decode_all,
};
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use transitus_core::logging::Secret;
use transitus_fido::ble::platform::{self as ble_platform, BleLink};
use transitus_fido::ble::{BleChannel, BleDeviceInfo, BleIo};
use transitus_fido::credman::{Credential, CredentialManagement};
use transitus_fido::ctap::command::GET_INFO;
use transitus_fido::ctap::{CtapChannel, Limits};
use transitus_fido::ctaphid::{CtapHid, CtapReply, Exchange, HidIo, KeepAlive};
use transitus_fido::hid::{self, HidDeviceInfo, HidTransport};
use transitus_fido::nfc::reader::{self as nfc_reader, NfcDeviceInfo, PcscCard};
use transitus_fido::nfc::{CardIo, NfcChannel};
use transitus_fido::pin::{ClientPin, PIN_UV_AUTH_PROTOCOL, PinToken, TokenRequest};
use transitus_fido::select::{Selection, select_by_touch};
use transitus_fido::{FidoError, run_blocking};

use super::{
    CeremonyCancel, GuardedOperation, Hresult, OperationId, OperationKind, PinPurpose, Reply,
    UvRequirement, WebAuthnBackend, WebAuthnPrompter, encode_ctap,
};

/// The WebAuthn API version reported (FreeRDP reports the same).
pub const API_VERSION: u32 = 4;

/// CTAP2_ERR_NO_CREDENTIALS: what a server maps to "no authenticator" for a sign-in.
const NO_CREDENTIALS: u8 = 0x2E;
/// CTAP2_ERR_USER_ACTION_TIMEOUT.
const USER_ACTION_TIMEOUT: u8 = 0x2F;
/// CTAP2_ERR_UV_BLOCKED and CTAP2_ERR_UV_INVALID: the key's own verification failed.
const UV_FAILED: [u8; 2] = [0x3C, 0x3F];
/// CTAP2_ERR_PIN_REQUIRED.
const PIN_REQUIRED: u8 = 0x36;
/// `WEBAUTHN_CTAP_TRANSPORT_USB`.
const TRANSPORT_USB: u32 = 0x0000_0001;
/// `WEBAUTHN_CTAP_TRANSPORT_NFC`.
const TRANSPORT_NFC: u32 = 0x0000_0002;
/// `WEBAUTHN_CTAP_TRANSPORT_BLE`.
const TRANSPORT_BLE: u32 = 0x0000_0004;
/// How long a key may take for a command that needs no touch.
const QUICK: Duration = Duration::from_secs(5);
/// How long a GET_CREDENTIALS may take, PIN entry included.
const LISTING_TIMEOUT: Duration = Duration::from_secs(60);
/// The `WEBAUTHN_CREDENTIAL_DETAILS` version of a GET_CREDENTIALS entry with every field
/// (MS-RDPEWA 2.2.2.2).
const CREDENTIAL_DETAILS_VERSION: u64 = 4;
/// The provider name in `deviceInfo`.
const PROVIDER_NAME: &str = "Transitus";
/// The name of a key that names no product.
const UNNAMED_KEY: &str = "Security key";

/// The security keys a [`HidBackend`] reaches.
pub trait SecurityKeys: Send + Sync + 'static {
    type Io: HidIo + Send + 'static;
    type Card: CardIo + Send + 'static;
    type Ble: BleIo + Send + 'static;

    /// The USB FIDO keys connected now.
    fn list(&self) -> Result<Vec<HidDeviceInfo>, FidoError>;
    /// Opens the USB key at `path`.
    fn open(&self, path: &str) -> Result<Self::Io, FidoError>;
    /// Exchanges `pin` for a PIN token of the USB key at `path`; the key must not be open
    /// elsewhere in this process meanwhile.
    fn pin_token(&self, path: &str, pin: &str) -> Result<PinToken, FidoError>;
    /// The NFC keys lying on a reader now.
    fn list_nfc(&self) -> Result<Vec<NfcDeviceInfo>, FidoError>;
    /// Connects to the card on `reader`.
    fn open_nfc(&self, reader: &str) -> Result<Self::Card, FidoError>;
    /// The paired BLE keys known now.
    fn list_ble(&self) -> Result<Vec<BleDeviceInfo>, FidoError>;
    /// Opens the BLE key at `path`, connecting it first when it is not connected.
    fn open_ble(&self, path: &str, limits: Limits<'_>) -> Result<Self::Ble, FidoError>;
    /// Exchanges `pin` for the token `request` names, over an open channel to the key.
    fn channel_token(
        &self,
        channel: &mut dyn CtapChannel,
        pin: &str,
        request: TokenRequest<'_>,
        limits: Limits<'_>,
    ) -> Result<PinToken, FidoError> {
        ClientPin::token(channel, pin, request, limits)
    }
}

/// USB keys through hidapi, NFC keys through PC/SC and BLE keys through BlueZ
/// (`transitus-fido`).
#[derive(Clone, Copy, Debug, Default)]
pub struct HidKeys;

impl SecurityKeys for HidKeys {
    type Io = HidTransport;
    type Card = PcscCard;
    type Ble = BleLink;

    fn list(&self) -> Result<Vec<HidDeviceInfo>, FidoError> {
        hid::list_devices()
    }

    fn open(&self, path: &str) -> Result<HidTransport, FidoError> {
        HidTransport::open(path)
    }

    fn pin_token(&self, path: &str, pin: &str) -> Result<PinToken, FidoError> {
        PinToken::obtain(path, pin)
    }

    fn list_nfc(&self) -> Result<Vec<NfcDeviceInfo>, FidoError> {
        nfc_reader::list_keys()
    }

    fn open_nfc(&self, reader: &str) -> Result<PcscCard, FidoError> {
        PcscCard::open(reader)
    }

    fn list_ble(&self) -> Result<Vec<BleDeviceInfo>, FidoError> {
        ble_platform::list_keys()
    }

    fn open_ble(&self, path: &str, limits: Limits<'_>) -> Result<BleLink, FidoError> {
        BleLink::open(path, limits)
    }
}

/// One key, by the transport it is reached over.
#[derive(Clone, Debug, PartialEq, Eq)]
enum KeyRef {
    Hid(HidDeviceInfo),
    Nfc(NfcDeviceInfo),
    Ble(BleDeviceInfo),
}

impl KeyRef {
    /// The product the key names (a BLE key the name it has in the Bluetooth settings); NFC keys
    /// name none.
    fn product(&self) -> &str {
        match self {
            Self::Hid(device) => &device.product,
            Self::Nfc(_) => "",
            Self::Ble(device) => &device.name,
        }
    }

    fn name(&self) -> &str {
        match self.product() {
            "" => UNNAMED_KEY,
            product => product,
        }
    }

    fn transport(&self) -> u32 {
        match self {
            Self::Hid(_) => TRANSPORT_USB,
            Self::Nfc(_) => TRANSPORT_NFC,
            Self::Ble(_) => TRANSPORT_BLE,
        }
    }

    /// `deviceInfo` of the key before (or without) its `authenticatorGetInfo`.
    fn device_info(&self) -> DeviceInfo {
        match self {
            Self::Hid(_) => hid_device_info(),
            Self::Nfc(_) => DeviceInfo {
                provider_type: "Nfc".to_owned(),
                transports: TRANSPORT_NFC,
                ..hid_device_info()
            },
            Self::Ble(_) => DeviceInfo {
                provider_type: "Ble".to_owned(),
                transports: TRANSPORT_BLE,
                ..hid_device_info()
            },
        }
    }
}

/// An open channel to one key.
enum Channel<K: SecurityKeys> {
    Hid(CtapHid<K::Io>),
    Nfc(NfcChannel<K::Card>),
    Ble(BleChannel<K::Ble>),
}

impl<K: SecurityKeys> CtapChannel for Channel<K> {
    fn ctap2(
        &mut self,
        command: u8,
        cbor: &[u8],
        exchange: Exchange<'_>,
    ) -> Result<CtapReply, FidoError> {
        match self {
            Self::Hid(channel) => channel.ctap2(command, cbor, exchange),
            Self::Nfc(channel) => channel.ctap2(command, cbor, exchange),
            Self::Ble(channel) => channel.ctap2(command, cbor, exchange),
        }
    }
}

/// The USB keys, then the NFC keys, then the BLE keys; a failing transport lists none.
fn all_keys<K: SecurityKeys>(keys: &K) -> Vec<KeyRef> {
    let mut all: Vec<KeyRef> = keys
        .list()
        .inspect_err(|error| tracing::debug!(%error, "USB security keys could not be listed"))
        .unwrap_or_default()
        .into_iter()
        .map(KeyRef::Hid)
        .collect();
    all.extend(nfc_keys(keys).into_iter().map(KeyRef::Nfc));
    all.extend(ble_keys(keys).into_iter().map(KeyRef::Ble));
    all
}

fn nfc_keys<K: SecurityKeys>(keys: &K) -> Vec<NfcDeviceInfo> {
    keys.list_nfc()
        .inspect_err(|error| tracing::debug!(%error, "NFC security keys could not be listed"))
        .unwrap_or_default()
}

/// The paired BLE keys; without a system bus or bluetoothd there are none.
fn ble_keys<K: SecurityKeys>(keys: &K) -> Vec<BleDeviceInfo> {
    keys.list_ble()
        .inspect_err(|error| tracing::debug!(%error, "BLE security keys could not be listed"))
        .unwrap_or_default()
}

/// How a running ceremony or listing is stopped.
#[derive(Default)]
struct Stop {
    /// Read by the key exchange, which then cancels.
    flag: AtomicBool,
    /// Dismisses an open PIN question.
    token: CancellationToken,
}

impl Stop {
    fn stop(&self) {
        self.flag.store(true, Ordering::Release);
        self.token.cancel();
    }

    fn stopped(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }
}

/// The ceremonies running now, by the id a cancel names them by.
type Running = Arc<Mutex<HashMap<OperationId, Arc<Stop>>>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What one session's ceremonies and listings share.
#[derive(Default)]
struct Shared {
    /// The GET_CREDENTIALS in progress.
    listing: Mutex<Option<Arc<Stop>>>,
    /// Held by a ceremony or a listing while it talks to keys; a ceremony waits for a listing
    /// it stopped to let go.
    keys_in_use: Mutex<()>,
    /// The user declined the PIN question of a listing.
    listing_declined: AtomicBool,
}

/// WebAuthn on USB and NFC security keys (see the module docs).
pub struct HidBackend<K = HidKeys> {
    keys: Arc<K>,
    running: Running,
    shared: Arc<Shared>,
}

impl HidBackend {
    pub fn new() -> Self {
        Self::with_keys(HidKeys)
    }
}

impl Default for HidBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: SecurityKeys> HidBackend<K> {
    pub fn with_keys(keys: K) -> Self {
        Self {
            keys: Arc::new(keys),
            running: Arc::default(),
            shared: Arc::default(),
        }
    }

    /// The blocking pool runs `work`; its threads do not inherit a scoped subscriber, so the
    /// work logs where the session does.
    fn spawn<T: Send + 'static>(
        runtime: &Handle,
        work: impl FnOnce() -> T + Send + 'static,
        then: impl FnOnce(Result<T, FidoError>) + Send + 'static,
    ) {
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        runtime.spawn(async move {
            let result = run_blocking(move || {
                Ok::<_, FidoError>(tracing::dispatcher::with_default(&dispatch, work))
            })
            .await;
            then(result);
        });
    }

    fn authenticator_list(&self, reply: Reply) -> Result<(), Hresult> {
        let runtime = Handle::try_current().map_err(|_| Hresult::E_FAIL)?;
        let keys = self.keys.clone();
        Self::spawn(
            &runtime,
            move || -> Result<_, FidoError> {
                let mut all: Vec<KeyRef> = keys.list()?.into_iter().map(KeyRef::Hid).collect();
                all.extend(nfc_keys(&*keys).into_iter().map(KeyRef::Nfc));
                all.extend(ble_keys(&*keys).into_iter().map(KeyRef::Ble));
                Ok(all)
            },
            move |result| match result.and_then(|listed| listed) {
                Ok(listed) => reply.raw(authenticator_list(&listed)),
                Err(error) => {
                    tracing::debug!(%error, "security keys could not be listed");
                    reply.hresult(Hresult::E_FAIL);
                }
            },
        );
        Ok(())
    }

    /// GET_CREDENTIALS: see the module docs.
    fn credentials(&self, rp_id: Option<String>, reply: Reply) -> Result<(), Hresult> {
        let runtime = Handle::try_current().map_err(|_| Hresult::E_FAIL)?;
        let Some(rp_id) = rp_id.filter(|rp_id| !rp_id.is_empty()) else {
            reply.raw(credential_list("", &[]));
            return Ok(());
        };
        let busy = !lock(&self.running).is_empty() || lock(&self.shared.listing).is_some();
        if busy || self.shared.listing_declined.load(Ordering::Acquire) {
            tracing::debug!(busy, "credentials not listed");
            reply.raw(credential_list(&rp_id, &[]));
            return Ok(());
        }
        let stop = Arc::new(Stop::default());
        *lock(&self.shared.listing) = Some(stop.clone());
        let prompter = reply.prompter();
        let listing = Listing {
            access: Access {
                keys: self.keys.clone(),
                prompter: prompter.clone(),
                rp_id: rp_id.clone(),
                purpose: PinPurpose::Listing,
                stop,
                deadline: Instant::now() + LISTING_TIMEOUT,
                runtime: runtime.clone(),
            },
            shared: self.shared.clone(),
        };
        let shared = self.shared.clone();
        Self::spawn(
            &runtime,
            move || {
                let _done = Done(prompter);
                listing.run()
            },
            move |listed| {
                *lock(&shared.listing) = None;
                let listed = listed.unwrap_or_else(|error| {
                    tracing::warn!(%error, "the security key listing failed");
                    Vec::new()
                });
                reply.raw(credential_list(&rp_id, &listed));
            },
        );
        Ok(())
    }

    fn stop_listing(&self) {
        if let Some(listing) = lock(&self.shared.listing).as_ref() {
            listing.stop();
        }
    }
}

impl<K: SecurityKeys> WebAuthnBackend for HidBackend<K> {
    fn api_version(&self) -> Result<u32, Hresult> {
        Ok(API_VERSION)
    }

    /// No user-verifying platform authenticator: a security key is a roaming one.
    fn is_uvpaa(&self) -> Result<bool, Hresult> {
        Ok(false)
    }

    fn begin(&self, operation: GuardedOperation, reply: Reply) -> Result<(), Hresult> {
        let runtime = Handle::try_current().map_err(|_| Hresult::E_FAIL)?;
        let id = reply.operation().ok_or(Hresult::E_FAIL)?;
        self.stop_listing();
        let stop = Arc::new(Stop::default());
        lock(&self.running).insert(id, stop.clone());
        let prompter = reply.prompter();
        let cancel = reply.canceller().ok_or(Hresult::E_FAIL)?;
        let ceremony = Ceremony {
            access: Access {
                keys: self.keys.clone(),
                prompter: prompter.clone(),
                rp_id: operation.rp_id().to_owned(),
                purpose: PinPurpose::Ceremony,
                stop,
                deadline: Instant::now() + operation.timeout(),
                runtime: runtime.clone(),
            },
            cancel,
            operation,
            shared: self.shared.clone(),
        };
        let running = self.running.clone();
        Self::spawn(
            &runtime,
            move || {
                let _done = Done(prompter);
                ceremony.run()
            },
            move |answer| {
                let answer = answer.unwrap_or_else(|error| {
                    tracing::warn!(%error, "the security key ceremony failed");
                    Answer::Hresult(Hresult::E_FAIL)
                });
                lock(&running).remove(&id);
                answer.send(reply);
            },
        );
        Ok(())
    }

    fn cancel(&self, operation: OperationId) {
        if let Some(stop) = lock(&self.running).get(&operation) {
            stop.stop();
        }
    }

    /// GET_AUTHENTICATOR_LIST from the connected keys, GET_CREDENTIALS from the keys' credential
    /// management.
    fn forward_raw(&self, request: &[u8], reply: Reply) -> Result<(), Hresult> {
        let request = RdpewaRequest::decode(request).map_err(|_| Hresult::E_INVALIDARG)?;
        match request.command {
            RpcCommand::GetAuthenticatorList => self.authenticator_list(reply),
            RpcCommand::GetCredentials => self.credentials(request.rp_id, reply),
            _ => Err(Hresult::E_NOTIMPL),
        }
    }

    fn cancel_raw(&self) {
        self.stop_listing();
    }
}

/// Dismisses the prompter's notices when the work ends or its task is dropped.
struct Done(Arc<dyn WebAuthnPrompter>);

impl Drop for Done {
    fn drop(&mut self) {
        self.0.done();
    }
}

/// GET_AUTHENTICATOR_LIST's answer: per key its version, name, an empty logo and "not locked"
/// (MS-RDPEWA 2.2.2.3; the fields FreeRDP sends).
fn authenticator_list(keys: &[KeyRef]) -> Vec<u8> {
    let entries = keys
        .iter()
        .map(|key| {
            CborValue::Map(BTreeMap::from([
                (CborKey::Int(1), CborValue::Unsigned(1)),
                (CborKey::Int(3), CborValue::Text(key.name().to_owned())),
                (CborKey::Int(4), CborValue::Bytes(Vec::new())),
                (CborKey::Int(5), CborValue::Bool(false)),
            ]))
        })
        .collect();
    RdpewaResponse::with_payload(
        Hresult::S_OK.code(),
        encode_ctap(&CborValue::Array(entries)),
    )
    .to_bytes()
}

/// GET_CREDENTIALS's answer (MS-RDPEWA 2.2.2.2): per credential the fields webauthn.dll sends,
/// the site as the request named it (the key stores no site name per credential), "removable"
/// (credential management deletes it), not backed up, no logo, no third-party payment.
fn credential_list(rp_id: &str, listed: &[(KeyRef, Credential)]) -> Vec<u8> {
    let text = |text: &str| CborValue::Text(text.to_owned());
    let entries = listed
        .iter()
        .map(|(key, credential)| {
            let mut user = BTreeMap::from([(
                CborKey::text("id"),
                CborValue::Bytes(credential.user.id.clone()),
            )]);
            if let Some(name) = &credential.user.name {
                user.insert(CborKey::text("name"), text(name));
            }
            if let Some(display_name) = &credential.user.display_name {
                user.insert(CborKey::text("displayName"), text(display_name));
            }
            CborValue::Map(BTreeMap::from([
                (
                    CborKey::Int(0),
                    CborValue::Unsigned(CREDENTIAL_DETAILS_VERSION),
                ),
                (CborKey::Int(1), CborValue::Bytes(credential.id.clone())),
                (
                    CborKey::Int(2),
                    CborValue::Map(BTreeMap::from([(CborKey::text("id"), text(rp_id))])),
                ),
                (CborKey::Int(3), CborValue::Map(user)),
                (CborKey::Int(4), CborValue::Bool(true)),
                (CborKey::Int(5), CborValue::Bool(false)),
                (CborKey::Int(6), text(key.name())),
                (CborKey::Int(7), CborValue::Bytes(Vec::new())),
                (CborKey::Int(8), CborValue::Bool(false)),
                (
                    CborKey::Int(9),
                    CborValue::Unsigned(u64::from(key.transport())),
                ),
            ]))
        })
        .collect();
    RdpewaResponse::with_payload(
        Hresult::S_OK.code(),
        encode_ctap(&CborValue::Array(entries)),
    )
    .to_bytes()
}

/// How a ceremony ends.
enum Answer {
    Hresult(Hresult),
    /// The key's CTAP status byte and response map.
    Ctap {
        status: u8,
        data: Vec<u8>,
        device: DeviceInfo,
    },
}

impl Answer {
    fn status(status: u8) -> Self {
        Self::Ctap {
            status,
            data: Vec::new(),
            device: hid_device_info(),
        }
    }

    fn send(self, reply: Reply) {
        match self {
            Self::Hresult(hresult) => reply.hresult(hresult),
            Self::Ctap {
                status,
                data,
                device,
            } => {
                let mut response = Vec::with_capacity(1 + data.len());
                response.push(status);
                response.extend_from_slice(&data);
                reply.webauthn(&WebAuthnResponsePayload {
                    device_info: device,
                    status: 0,
                    response,
                });
            }
        }
    }
}

/// `deviceInfo` of a USB key before (or without) its `authenticatorGetInfo`.
fn hid_device_info() -> DeviceInfo {
    DeviceInfo {
        provider_type: "Hid".to_owned(),
        provider_name: PROVIDER_NAME.to_owned(),
        transports: TRANSPORT_USB,
        ..DeviceInfo::default()
    }
}

/// What `authenticatorGetInfo` says about the selected key.
#[derive(Debug, Default)]
struct KeyInfo {
    aaguid: [u8; 16],
    max_msg_size: Option<u32>,
    max_large_blob: Option<u32>,
    /// A PIN is set and PIN/UV auth protocol 1 is offered.
    pin: bool,
    /// Built-in user verification (fingerprint) is set up.
    built_in_uv: bool,
    credential_management: Option<CredentialManagement>,
}

impl KeyInfo {
    fn read<C: CtapChannel + ?Sized>(
        channel: &mut C,
        exchange: Exchange<'_>,
    ) -> Result<Self, FidoError> {
        let data = channel.ctap2(GET_INFO, &[], exchange)?.into_data()?;
        let map = decode_map(&data, "authenticatorGetInfo")?;
        let options = map
            .get(&CborKey::Int(4))
            .and_then(|options| options.as_map().ok());
        let option = |name: &str| {
            options
                .and_then(|options| options.get(&CborKey::text(name)))
                .and_then(|value| value.as_bool().ok())
        };
        let protocol_1 = match map.get(&CborKey::Int(6)) {
            None => true,
            Some(protocols) => protocols.as_array().is_ok_and(|protocols| {
                protocols
                    .iter()
                    .any(|protocol| protocol.as_u64().ok() == Some(u64::from(PIN_UV_AUTH_PROTOCOL)))
            }),
        };
        Ok(Self {
            aaguid: map
                .get(&CborKey::Int(3))
                .and_then(|aaguid| aaguid.as_bytes().ok())
                .and_then(|aaguid| aaguid.try_into().ok())
                .unwrap_or_default(),
            max_msg_size: map
                .get(&CborKey::Int(5))
                .and_then(|size| size.as_u32().ok()),
            max_large_blob: map
                .get(&CborKey::Int(0x0B))
                .and_then(|size| size.as_u32().ok()),
            pin: option("clientPin") == Some(true) && protocol_1,
            built_in_uv: option("uv") == Some(true),
            credential_management: CredentialManagement::offered(
                option("credMgmt") == Some(true),
                option("pinUvAuthToken") == Some(true),
                option("credentialMgmtPreview") == Some(true),
            ),
        })
    }

    /// How the user is verified for `operation`.
    fn verification(&self, operation: &GuardedOperation) -> Verification {
        let requirement = operation.user_verification();
        if operation.pin_required() && self.pin {
            Verification::Pin
        } else if requirement != UvRequirement::Discouraged && self.built_in_uv {
            Verification::BuiltIn
        } else if requirement == UvRequirement::Required && self.pin {
            Verification::Pin
        } else {
            Verification::AsSent
        }
    }

    fn device_info(&self, key: &KeyRef, uv_retries: u32) -> DeviceInfo {
        let defaults = DeviceInfo::default();
        DeviceInfo {
            max_msg_size: self.max_msg_size.unwrap_or(defaults.max_msg_size),
            max_serialized_large_blob_array: self
                .max_large_blob
                .unwrap_or(defaults.max_serialized_large_blob_array),
            product: key.product().to_owned(),
            aa_guid: self.aaguid,
            uv_status: u32::from(self.built_in_uv),
            uv_retries,
            ..key.device_info()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verification {
    /// The key verifies the user itself (`uv` option).
    BuiltIn,
    /// The PIN from the prompter (`pinUvAuthParam`).
    Pin,
    /// The map as the guard re-encoded it.
    AsSent,
}

fn decode_map(data: &[u8], what: &str) -> Result<BTreeMap<CborKey, CborValue>, FidoError> {
    decode_all(data)
        .and_then(CborValue::into_map)
        .map_err(|_| FidoError::Protocol(format!("an unreadable {what} answer")))
}

/// The CTAP map keys of the options, `pinUvAuthParam` and `pinUvAuthProtocol`.
fn uv_keys(kind: OperationKind) -> (i64, i64, i64) {
    match kind {
        OperationKind::MakeCredential => (7, 8, 9),
        OperationKind::GetAssertion => (5, 6, 7),
    }
}

/// What a ceremony and a listing on the blocking pool both need: the keys, the prompter and
/// the limits of the work.
struct Access<K> {
    keys: Arc<K>,
    prompter: Arc<dyn WebAuthnPrompter>,
    rp_id: String,
    purpose: PinPurpose,
    stop: Arc<Stop>,
    deadline: Instant,
    runtime: Handle,
}

impl<K: SecurityKeys> Access<K> {
    fn remaining(&self) -> Result<Duration, FidoError> {
        match self.deadline.checked_duration_since(Instant::now()) {
            Some(remaining) if !remaining.is_zero() => Ok(remaining),
            _ => Err(FidoError::Timeout),
        }
    }

    fn limits(&self) -> Result<Limits<'_>, FidoError> {
        Ok(Limits {
            timeout: self.remaining()?.min(QUICK),
            cancelled: Some(&self.stop.flag),
        })
    }

    fn quick(&self) -> Result<Exchange<'_>, FidoError> {
        Ok(self.limits()?.exchange())
    }

    fn open_hid(&self, path: &str) -> Result<CtapHid<K::Io>, FidoError> {
        CtapHid::open(self.keys.open(path)?)
    }

    fn open(&self, key: &KeyRef) -> Result<Channel<K>, FidoError> {
        Ok(match key {
            KeyRef::Hid(device) => Channel::Hid(self.open_hid(&device.path)?),
            KeyRef::Nfc(device) => {
                Channel::Nfc(NfcChannel::open(self.keys.open_nfc(&device.reader)?)?)
            }
            KeyRef::Ble(device) => {
                let link = self.keys.open_ble(
                    &device.path,
                    Limits {
                        timeout: self.remaining()?,
                        cancelled: Some(&self.stop.flag),
                    },
                )?;
                Channel::Ble(BleChannel::open(link)?)
            }
        })
    }

    /// The prompter's answer; `None` when the user cancels, the work is stopped or its time
    /// runs out (the question is dismissed then).
    fn ask_pin(&self, retries: u32) -> Option<Secret<String>> {
        let remaining = self.remaining().ok()?;
        let question = self.prompter.pin(&self.rp_id, retries, self.purpose);
        let cancelled = self.stop.token.clone();
        let (answer, answered) = oneshot::channel();
        self.runtime.spawn(async move {
            let pin = tokio::select! {
                biased;
                () = cancelled.cancelled() => None,
                pin = question => pin,
                () = tokio::time::sleep(remaining) => None,
            };
            let _ = answer.send(pin);
        });
        answered.blocking_recv().ok().flatten()
    }

    /// A PIN token from the user's PIN, asking again after a wrong one while retries are left.
    /// A USB key's channel is closed while the token is obtained through its path (the token
    /// library opens the key itself) and reopened after; `token` is used over the channel
    /// otherwise (NFC keys, and every key when `over_channel`).
    fn pin_token(
        &self,
        key: &KeyRef,
        mut channel: Channel<K>,
        request: TokenRequest<'_>,
        over_channel: bool,
    ) -> Result<(PinToken, u32, Channel<K>), PinFailure> {
        loop {
            let retries = ClientPin::retries(&mut channel, self.limits()?)?;
            if retries == 0 {
                return Err(FidoError::PinBlocked.into());
            }
            let Some(pin) = self.ask_pin(retries) else {
                let by_user = !self.stop.stopped() && self.remaining().is_ok();
                return Err(if by_user {
                    PinFailure::Declined
                } else {
                    FidoError::Cancelled.into()
                });
            };
            if self.stop.stopped() {
                return Err(FidoError::Cancelled.into());
            }
            let token = match key {
                KeyRef::Hid(device) if !over_channel => {
                    drop(channel);
                    let token = self.keys.pin_token(&device.path, pin.expose_secret());
                    channel = self.open(key)?;
                    token
                }
                _ => self.keys.channel_token(
                    &mut channel,
                    pin.expose_secret(),
                    request,
                    self.limits()?,
                ),
            };
            drop(pin);
            match token {
                Ok(token) => return Ok((token, retries, channel)),
                Err(FidoError::PinInvalid) => {
                    tracing::debug!("wrong security key PIN");
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

/// Why no PIN token came.
#[derive(Debug)]
enum PinFailure {
    /// The user dismissed the PIN question.
    Declined,
    Fido(FidoError),
}

impl From<FidoError> for PinFailure {
    fn from(error: FidoError) -> Self {
        Self::Fido(error)
    }
}

impl From<PinFailure> for FidoError {
    fn from(failure: PinFailure) -> Self {
        match failure {
            PinFailure::Declined => Self::Cancelled,
            PinFailure::Fido(error) => error,
        }
    }
}

/// One ceremony on the blocking pool.
struct Ceremony<K> {
    access: Access<K>,
    /// Lets the prompter's touch notice stop this ceremony.
    cancel: CeremonyCancel,
    operation: GuardedOperation,
    shared: Arc<Shared>,
}

impl<K: SecurityKeys> Ceremony<K> {
    fn run(&self) -> Answer {
        let _keys = lock(&self.shared.keys_in_use);
        match self.attempt() {
            Ok(answer) => answer,
            Err(_) if self.access.stop.stopped() => Answer::Hresult(Hresult::NTE_USER_CANCELLED),
            Err(error) => self.failure(&error),
        }
    }

    fn touch(&self) {
        self.access.prompter.touch(
            self.operation.rp_id(),
            self.operation.kind(),
            self.access.deadline,
            &self.cancel,
        );
    }

    fn no_authenticator(&self) -> Answer {
        match self.operation.kind() {
            OperationKind::GetAssertion => Answer::status(NO_CREDENTIALS),
            OperationKind::MakeCredential => Answer::Hresult(Hresult::NTE_NOT_FOUND),
        }
    }

    fn failure(&self, error: &FidoError) -> Answer {
        match error {
            FidoError::NoDevice => self.no_authenticator(),
            FidoError::Cancelled => Answer::Hresult(Hresult::NTE_USER_CANCELLED),
            FidoError::Timeout => Answer::status(USER_ACTION_TIMEOUT),
            FidoError::NoCredential => Answer::status(NO_CREDENTIALS),
            FidoError::PinInvalid => Answer::status(0x31),
            FidoError::PinBlocked => Answer::status(0x32),
            FidoError::PinNotSet => Answer::status(0x35),
            FidoError::PinRequired => Answer::status(PIN_REQUIRED),
            FidoError::Ctap(status) => Answer::status(*status),
            FidoError::Protocol(_) | FidoError::Backend(_) => {
                tracing::warn!(%error, "the security key ceremony failed");
                Answer::Hresult(Hresult::E_FAIL)
            }
        }
    }

    fn attempt(&self) -> Result<Answer, FidoError> {
        let Some((key, mut channel)) = self.select()? else {
            return Ok(self.no_authenticator());
        };
        let info = KeyInfo::read(&mut channel, self.access.quick()?)?;
        let mut verification = info.verification(&self.operation);
        let mut uv_retries = 0;
        loop {
            tracing::debug!(?verification, "security key user verification");
            let token = if verification == Verification::Pin {
                let (token, retries, reopened) =
                    self.access
                        .pin_token(&key, channel, TokenRequest::Default, false)?;
                channel = reopened;
                uv_retries = retries;
                Some(token)
            } else {
                None
            };
            let map = self.request_map(verification, token.as_ref())?;
            drop(token);
            let reply = self.command(&mut channel, &map)?;
            tracing::debug!(
                status = reply.status,
                size = reply.data.len(),
                "the security key answered"
            );
            // The PIN is the fallback when the key's own verification failed or is blocked, and
            // when a CTAP 2.0 key with a PIN refuses to create a credential without it.
            let fall_back = match verification {
                Verification::BuiltIn => UV_FAILED.contains(&reply.status),
                Verification::AsSent => reply.status == PIN_REQUIRED,
                Verification::Pin => false,
            };
            if fall_back && info.pin {
                verification = Verification::Pin;
                continue;
            }
            return Ok(Answer::Ctap {
                status: reply.status,
                data: reply.data,
                device: info.device_info(&key, uv_retries),
            });
        }
    }

    /// The key to use: the only USB key or the one the user touches; without USB keys, the
    /// first NFC key on a reader; without either, the first paired BLE key that connects. `None`
    /// when there is no key at all.
    fn select(&self) -> Result<Option<(KeyRef, Channel<K>)>, FidoError> {
        let devices = self.access.keys.list()?;
        tracing::debug!(keys = devices.len(), "USB security keys connected");
        if !devices.is_empty() {
            let (device, channel) = self.select_hid(devices)?;
            return Ok(Some((KeyRef::Hid(device), Channel::Hid(channel))));
        }
        let readers = nfc_keys(&*self.access.keys);
        tracing::debug!(keys = readers.len(), "NFC security keys on readers");
        for device in readers {
            let key = KeyRef::Nfc(device);
            match self.access.open(&key) {
                Ok(channel) => return Ok(Some((key, channel))),
                Err(error) => tracing::debug!(%error, "an NFC security key could not be opened"),
            }
        }
        let paired = ble_keys(&*self.access.keys);
        tracing::debug!(keys = paired.len(), "paired BLE security keys");
        for device in paired {
            if self.access.stop.stopped() {
                return Err(FidoError::Cancelled);
            }
            let key = KeyRef::Ble(device);
            match self.access.open(&key) {
                Ok(channel) => return Ok(Some((key, channel))),
                Err(error) => tracing::debug!(%error, "a BLE security key could not be opened"),
            }
        }
        Ok(None)
    }

    fn select_hid(
        &self,
        devices: Vec<HidDeviceInfo>,
    ) -> Result<(HidDeviceInfo, CtapHid<K::Io>), FidoError> {
        let mut opened = Vec::new();
        let mut last_error = FidoError::NoDevice;
        for device in devices {
            match self.access.open_hid(&device.path) {
                Ok(channel) => opened.push((device, channel)),
                Err(error) => {
                    tracing::debug!(%error, "a security key could not be opened");
                    last_error = error;
                }
            }
        }
        if opened.len() <= 1 {
            return opened.pop().ok_or(last_error);
        }
        let (devices, mut channels): (Vec<_>, Vec<_>) = opened.into_iter().unzip();
        let mut notice = |_| self.touch();
        let index = select_by_touch(
            &mut channels,
            Selection {
                timeout: self.access.remaining()?,
                cancelled: Some(&self.access.stop.flag),
                on_event: Some(&mut notice),
            },
        )?;
        let device = devices.into_iter().nth(index);
        let channel = channels.into_iter().nth(index);
        device.zip(channel).ok_or(FidoError::NoDevice)
    }

    /// The CTAP map to send: the guard's, with the user verification of `verification`.
    fn request_map(
        &self,
        verification: Verification,
        token: Option<&PinToken>,
    ) -> Result<Vec<u8>, FidoError> {
        if verification == Verification::AsSent {
            return Ok(self.operation.ctap_map().to_vec());
        }
        let mut map = decode_map(self.operation.ctap_map(), "request")?;
        let (options_key, param_key, protocol_key) = uv_keys(self.operation.kind());
        let mut options = match map.remove(&CborKey::Int(options_key)) {
            Some(CborValue::Map(options)) => options,
            _ => BTreeMap::new(),
        };
        match token {
            Some(token) => {
                options.remove(&CborKey::text("uv"));
                let param = token.auth_param(self.operation.client_data_hash());
                map.insert(CborKey::Int(param_key), CborValue::Bytes(param));
                map.insert(
                    CborKey::Int(protocol_key),
                    CborValue::Unsigned(u64::from(PIN_UV_AUTH_PROTOCOL)),
                );
            }
            None => {
                options.insert(CborKey::text("uv"), CborValue::Bool(true));
            }
        }
        if !options.is_empty() {
            map.insert(CborKey::Int(options_key), CborValue::Map(options));
        }
        Ok(encode_ctap(&CborValue::Map(map)))
    }

    /// MakeCredential or GetAssertion, with the touch notice on the first "user presence
    /// needed".
    fn command(&self, channel: &mut Channel<K>, map: &[u8]) -> Result<CtapReply, FidoError> {
        let mut noticed = false;
        let mut keepalive = |state: KeepAlive| {
            if state == KeepAlive::UserPresenceNeeded && !noticed {
                noticed = true;
                self.touch();
            }
        };
        channel.ctap2(
            self.operation.kind().subcommand(),
            map,
            Exchange {
                timeout: self.access.remaining()?,
                cancelled: Some(&self.access.stop.flag),
                on_keepalive: Some(&mut keepalive),
            },
        )
    }
}

/// One GET_CREDENTIALS on the blocking pool.
struct Listing<K> {
    access: Access<K>,
    shared: Arc<Shared>,
}

impl<K: SecurityKeys> Listing<K> {
    /// The site's credentials of every key that lists them; a key that fails is left out.
    fn run(&self) -> Vec<(KeyRef, Credential)> {
        let _keys = match self.shared.keys_in_use.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                tracing::debug!("credentials not listed: the keys are in use");
                return Vec::new();
            }
        };
        let mut listed = Vec::new();
        for key in all_keys(&*self.access.keys) {
            if self.access.stop.stopped() {
                break;
            }
            // Waking a BLE key could take the whole listing; a ceremony connects it instead.
            if matches!(&key, KeyRef::Ble(device) if !device.connected) {
                continue;
            }
            match self.key_credentials(&key) {
                Ok(credentials) => {
                    tracing::debug!(credentials = credentials.len(), "a security key listed");
                    listed.extend(
                        credentials
                            .into_iter()
                            .map(|credential| (key.clone(), credential)),
                    );
                }
                Err(PinFailure::Declined) => {
                    tracing::debug!("the credential listing PIN was declined");
                    self.shared.listing_declined.store(true, Ordering::Release);
                    break;
                }
                Err(PinFailure::Fido(error)) => {
                    tracing::debug!(%error, "a security key did not list its credentials");
                }
            }
        }
        listed
    }

    fn key_credentials(&self, key: &KeyRef) -> Result<Vec<Credential>, PinFailure> {
        let mut channel = self.access.open(key)?;
        let info = KeyInfo::read(&mut channel, self.access.quick()?)?;
        let Some(manager) = info.credential_management.filter(|_| info.pin) else {
            return Ok(Vec::new());
        };
        let rp_id = self.access.rp_id.as_str();
        let (token, _, mut channel) =
            self.access
                .pin_token(key, channel, manager.token_request(rp_id), true)?;
        Ok(manager.credentials(&mut channel, &token, rp_id, self.access.limits()?)?)
    }
}
