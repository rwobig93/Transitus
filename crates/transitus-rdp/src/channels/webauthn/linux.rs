//! The Linux backend: the server's CTAP2 requests go to a USB security key over CTAPHID.
//!
//! Linux has no WebAuthn service, so the client talks to the key itself, as FreeRDP does with
//! libfido2. The key gets the guard's re-encoded CTAP map with the server's clientDataHash
//! unchanged, so hosts that send only the hash work; the key's CTAP status and response map go
//! back unchanged inside the MS-RDPEWA answer. There is no platform authenticator.
//!
//! A ceremony runs on tokio's blocking pool (HID reads block until the key answers or is
//! touched):
//!
//! 1. the connected keys: none answers "no authenticator" (`CTAP2_ERR_NO_CREDENTIALS` for
//!    GetAssertion, `NTE_NOT_FOUND` for MakeCredential); several are narrowed to the one the
//!    user touches, with the prompter's touch notice;
//! 2. `authenticatorGetInfo`: built-in user verification, PIN, message size, AAGUID;
//! 3. user verification: the key's own (`uv` option) when the request requires or prefers it and
//!    the key has it; otherwise, when the request requires it (or demands the PIN) and the key
//!    has a PIN, the PIN from the prompter, turned into `pinUvAuthParam` over the server's
//!    clientDataHash (PIN/UV auth protocol 1); a wrong PIN asks again while retries are left.
//!    A key whose own verification fails, or a CTAP 2.0 key that refuses to register without
//!    its PIN, gets the PIN the same way;
//! 4. the command, with the touch notice on the key's first "user presence needed" KEEPALIVE.
//!
//! A cancel (the server's, the connection's or the session's) sends CTAPHID_CANCEL and dismisses
//! an open PIN question. The PIN lives in a [`Secret`] only until it is exchanged for a token,
//! and the token only for the ceremony; neither is logged.
//!
//! Device access needs read and write on `/dev/hidraw*` (systemd's `70-uaccess` rule grants it
//! for FIDO keys).

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ironrdp_rdpewa::pdu::{
    CborKey, CborValue, DeviceInfo, RdpewaRequest, RdpewaResponse, RpcCommand,
    WebAuthnResponsePayload, decode_all,
};
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use transitus_core::logging::Secret;
use transitus_fido::ctaphid::{CtapHid, CtapReply, Exchange, HidIo, KeepAlive};
use transitus_fido::hid::{self, HidDeviceInfo, HidTransport};
use transitus_fido::pin::{PIN_UV_AUTH_PROTOCOL, PinToken};
use transitus_fido::select::{Selection, select_by_touch};
use transitus_fido::{FidoError, run_blocking};

use super::{
    CeremonyCancel, GuardedOperation, Hresult, OperationId, OperationKind, Reply, UvRequirement,
    WebAuthnBackend, WebAuthnPrompter, encode_ctap,
};

/// The WebAuthn API version reported (FreeRDP reports the same).
pub const API_VERSION: u32 = 4;

const GET_INFO: u8 = 0x04;
const CLIENT_PIN: u8 = 0x06;
const GET_PIN_RETRIES: u64 = 0x01;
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
/// How long a key may take for a command that needs no touch.
const QUICK: Duration = Duration::from_secs(5);
/// The provider name in `deviceInfo`.
const PROVIDER_NAME: &str = "Transitus";
/// The name of a key that names no product.
const UNNAMED_KEY: &str = "Security key";

/// The security keys a [`HidBackend`] reaches.
pub trait SecurityKeys: Send + Sync + 'static {
    type Io: HidIo + Send + 'static;

    /// The FIDO keys connected now.
    fn list(&self) -> Result<Vec<HidDeviceInfo>, FidoError>;
    /// Opens the key at `path`.
    fn open(&self, path: &str) -> Result<Self::Io, FidoError>;
    /// Exchanges `pin` for a PIN token of the key at `path`; the key must not be open
    /// elsewhere in this process meanwhile.
    fn pin_token(&self, path: &str, pin: &str) -> Result<PinToken, FidoError>;
}

/// USB security keys through hidapi (`transitus-fido`).
#[derive(Clone, Copy, Debug, Default)]
pub struct HidKeys;

impl SecurityKeys for HidKeys {
    type Io = HidTransport;

    fn list(&self) -> Result<Vec<HidDeviceInfo>, FidoError> {
        hid::list_devices()
    }

    fn open(&self, path: &str) -> Result<HidTransport, FidoError> {
        HidTransport::open(path)
    }

    fn pin_token(&self, path: &str, pin: &str) -> Result<PinToken, FidoError> {
        PinToken::obtain(path, pin)
    }
}

/// How a running ceremony is stopped.
#[derive(Default)]
struct Stop {
    /// Read by the HID exchange, which then sends CTAPHID_CANCEL.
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

/// WebAuthn on USB security keys (see the module docs).
pub struct HidBackend<K = HidKeys> {
    keys: Arc<K>,
    running: Running,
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
        let stop = Arc::new(Stop::default());
        lock(&self.running).insert(id, stop.clone());
        let prompter = reply.prompter();
        let cancel = reply.canceller().ok_or(Hresult::E_FAIL)?;
        let ceremony = Ceremony {
            keys: self.keys.clone(),
            prompter: prompter.clone(),
            cancel,
            deadline: Instant::now() + operation.timeout(),
            operation,
            stop,
            runtime: runtime.clone(),
        };
        let running = self.running.clone();
        // The blocking pool's threads do not inherit a scoped subscriber; the ceremony logs
        // where the session does.
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        runtime.spawn(async move {
            let _done = Done(prompter);
            let answer = run_blocking(move || {
                Ok::<_, FidoError>(tracing::dispatcher::with_default(&dispatch, || {
                    ceremony.run()
                }))
            })
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "the security key ceremony failed");
                Answer::Hresult(Hresult::E_FAIL)
            });
            lock(&running).remove(&id);
            answer.send(reply);
        });
        Ok(())
    }

    fn cancel(&self, operation: OperationId) {
        if let Some(stop) = lock(&self.running).get(&operation) {
            stop.stop();
        }
    }

    /// GET_AUTHENTICATOR_LIST from the connected keys; GET_CREDENTIALS is not implemented (a
    /// security key lists its credentials only after a PIN).
    fn forward_raw(&self, request: &[u8], reply: Reply) -> Result<(), Hresult> {
        let command = RdpewaRequest::decode(request)
            .map(|request| request.command)
            .map_err(|_| Hresult::E_INVALIDARG)?;
        if command != RpcCommand::GetAuthenticatorList {
            return Err(Hresult::E_NOTIMPL);
        }
        let runtime = Handle::try_current().map_err(|_| Hresult::E_FAIL)?;
        let keys = self.keys.clone();
        runtime.spawn(async move {
            match run_blocking(move || keys.list()).await {
                Ok(devices) => reply.raw(authenticator_list(&devices)),
                Err(error) => {
                    tracing::debug!(%error, "security keys could not be listed");
                    reply.hresult(Hresult::E_FAIL);
                }
            }
        });
        Ok(())
    }
}

/// Dismisses the prompter's notices when the ceremony ends or its task is dropped.
struct Done(Arc<dyn WebAuthnPrompter>);

impl Drop for Done {
    fn drop(&mut self) {
        self.0.done();
    }
}

/// GET_AUTHENTICATOR_LIST's answer: per key its version, name, an empty logo and "not locked"
/// (MS-RDPEWA 2.2.2.3; the fields FreeRDP sends).
fn authenticator_list(devices: &[HidDeviceInfo]) -> Vec<u8> {
    let entries = devices
        .iter()
        .map(|device| {
            let name = if device.product.is_empty() {
                UNNAMED_KEY
            } else {
                device.product.as_str()
            };
            CborValue::Map(BTreeMap::from([
                (CborKey::Int(1), CborValue::Unsigned(1)),
                (CborKey::Int(3), CborValue::Text(name.to_owned())),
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
}

impl KeyInfo {
    fn read<T: HidIo>(channel: &mut CtapHid<T>, exchange: Exchange<'_>) -> Result<Self, FidoError> {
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

    fn device_info(&self, device: &HidDeviceInfo, uv_retries: u32) -> DeviceInfo {
        let defaults = DeviceInfo::default();
        DeviceInfo {
            max_msg_size: self.max_msg_size.unwrap_or(defaults.max_msg_size),
            max_serialized_large_blob_array: self
                .max_large_blob
                .unwrap_or(defaults.max_serialized_large_blob_array),
            product: device.product.clone(),
            aa_guid: self.aaguid,
            uv_status: u32::from(self.built_in_uv),
            uv_retries,
            ..hid_device_info()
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

/// One ceremony on the blocking pool.
struct Ceremony<K> {
    keys: Arc<K>,
    prompter: Arc<dyn WebAuthnPrompter>,
    /// Lets the prompter's touch notice stop this ceremony.
    cancel: CeremonyCancel,
    operation: GuardedOperation,
    stop: Arc<Stop>,
    deadline: Instant,
    runtime: Handle,
}

impl<K: SecurityKeys> Ceremony<K> {
    fn run(&self) -> Answer {
        match self.attempt() {
            Ok(answer) => answer,
            Err(_) if self.stop.stopped() => Answer::Hresult(Hresult::NTE_USER_CANCELLED),
            Err(error) => self.failure(&error),
        }
    }

    fn remaining(&self) -> Result<Duration, FidoError> {
        match self.deadline.checked_duration_since(Instant::now()) {
            Some(remaining) if !remaining.is_zero() => Ok(remaining),
            _ => Err(FidoError::Timeout),
        }
    }

    fn quick(&self) -> Result<Exchange<'_>, FidoError> {
        Ok(Exchange {
            timeout: self.remaining()?.min(QUICK),
            cancelled: Some(&self.stop.flag),
            on_keepalive: None,
        })
    }

    fn touch(&self) {
        self.prompter.touch(
            self.operation.rp_id(),
            self.operation.kind(),
            self.deadline,
            &self.cancel,
        );
    }

    fn open(&self, path: &str) -> Result<CtapHid<K::Io>, FidoError> {
        CtapHid::open(self.keys.open(path)?)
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
        let devices = self.keys.list()?;
        tracing::debug!(keys = devices.len(), "security keys connected");
        if devices.is_empty() {
            return Ok(self.no_authenticator());
        }
        let (device, mut channel) = self.select(devices)?;
        let info = KeyInfo::read(&mut channel, self.quick()?)?;
        let mut verification = info.verification(&self.operation);
        let mut uv_retries = 0;
        loop {
            tracing::debug!(?verification, "security key user verification");
            let token = if verification == Verification::Pin {
                let (token, retries, reopened) = self.pin_token(&device, channel)?;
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
                device: info.device_info(&device, uv_retries),
            });
        }
    }

    /// The key to use: the only one, or the one the user touches.
    fn select(
        &self,
        devices: Vec<HidDeviceInfo>,
    ) -> Result<(HidDeviceInfo, CtapHid<K::Io>), FidoError> {
        let mut opened = Vec::new();
        let mut last_error = FidoError::NoDevice;
        for device in devices {
            match self.open(&device.path) {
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
                timeout: self.remaining()?,
                cancelled: Some(&self.stop.flag),
                on_event: Some(&mut notice),
            },
        )?;
        let device = devices.into_iter().nth(index);
        let channel = channels.into_iter().nth(index);
        device.zip(channel).ok_or(FidoError::NoDevice)
    }

    /// A PIN token from the user's PIN, asking again after a wrong one while retries are left.
    /// The channel is closed while the token is obtained (the token library opens the key
    /// itself) and reopened after.
    fn pin_token(
        &self,
        device: &HidDeviceInfo,
        mut channel: CtapHid<K::Io>,
    ) -> Result<(PinToken, u32, CtapHid<K::Io>), FidoError> {
        loop {
            let retries = pin_retries(&mut channel, self.quick()?)?;
            if retries == 0 {
                return Err(FidoError::PinBlocked);
            }
            let pin = self.ask_pin(retries).ok_or(FidoError::Cancelled)?;
            if self.stop.stopped() {
                return Err(FidoError::Cancelled);
            }
            drop(channel);
            let token = self.keys.pin_token(&device.path, pin.expose_secret());
            drop(pin);
            channel = self.open(&device.path)?;
            match token {
                Ok(token) => return Ok((token, retries, channel)),
                Err(FidoError::PinInvalid) => {
                    tracing::debug!("wrong security key PIN");
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// The prompter's answer; `None` when the user cancels, the ceremony is cancelled or its
    /// time runs out (the question is dismissed then).
    fn ask_pin(&self, retries: u32) -> Option<Secret<String>> {
        let remaining = self.remaining().ok()?;
        let question = self.prompter.pin(self.operation.rp_id(), retries);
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
    fn command(&self, channel: &mut CtapHid<K::Io>, map: &[u8]) -> Result<CtapReply, FidoError> {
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
                timeout: self.remaining()?,
                cancelled: Some(&self.stop.flag),
                on_keepalive: Some(&mut keepalive),
            },
        )
    }
}

/// `authenticatorClientPIN` getPinRetries.
fn pin_retries<T: HidIo>(
    channel: &mut CtapHid<T>,
    exchange: Exchange<'_>,
) -> Result<u32, FidoError> {
    let request = encode_ctap(&CborValue::Map(BTreeMap::from([
        (
            CborKey::Int(1),
            CborValue::Unsigned(u64::from(PIN_UV_AUTH_PROTOCOL)),
        ),
        (CborKey::Int(2), CborValue::Unsigned(GET_PIN_RETRIES)),
    ])));
    let data = channel.ctap2(CLIENT_PIN, &request, exchange)?.into_data()?;
    decode_map(&data, "getPinRetries")?
        .get(&CborKey::Int(3))
        .and_then(|retries| retries.as_u32().ok())
        .ok_or_else(|| FidoError::Protocol("getPinRetries named no retries".into()))
}
