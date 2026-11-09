//! Smart card redirection (MS-RDPESC): one local reader, chosen by the user, appears on
//! the server as a smart card reader, and the server's PC/SC calls are replayed on the local
//! resource manager through `transitus_smartcard::redirect` ([`CardHost`]). The server sees a
//! PIN prompt of its own; the PIN reaches the card as an APDU and never passes through this
//! application's UI.
//!
//! # IronRDP (`ironrdp-rdpdr` 0.9, read 2026-10)
//!
//! `ironrdp-rdpdr` announces a smart card device (`Rdpdr::with_smartcard`) and decodes the
//! IOCTL calls of MS-RDPESC 2.2.2 into `ScardCall`s with the input bounds-checked (the APDU of
//! a Transmit and every string are read only as far as the message goes). What it leaves to
//! the backend, and how this module handles it:
//!
//! - `RdpdrBackend::handle_scard_call` may return completions at once, but most calls wait on
//!   PC/SC, so every reply goes out of band instead: each call returns none and ends in exactly
//!   one [`Reply`] on a channel the session loop drains ([`super::Channels::smartcard_replies`]).
//! - PC/SC calls block (a status change waits for card events, by default forever), so they
//!   run on worker threads: one per server context (reader list and status changes, which the
//!   server cancels with `SCardCancel`) and one per connected card, each with its own local
//!   context (pcsc-lite serialises the calls of one context, so a card must not share the one a
//!   status change is blocked on). A card thread holds a transaction open between the server's
//!   `BeginTransaction` and `EndTransaction`.
//! - `Control` and `GetAttrib` run on the card thread of their handle (inside a transaction
//!   too), which is what PIN pad readers need: the server asks the reader for its features and
//!   has the PIN entered on the reader. Only the feature request and the reader's own PIN
//!   features get through, their codes translated between the Windows and pcsc-lite numbering
//!   ([`control`]). Attribute ids are the same on both; one `pcsc` cannot name is unsupported.
//! - Calls it decodes but this module does not implement (`SetAttrib`, `Reconnect`, `State`,
//!   `LocateCards*`, reader groups) and `ScardCall::Unsupported` are answered with
//!   `SCARD_E_UNSUPPORTED_FEATURE`. An IOCTL code it does not know fails to decode and gets no
//!   reply (the message is dropped as for any optional channel).
//! - Its `ListReaders_Return` takes a character set since 0.9 (UTF-16 only before);
//!   [`ReaderList`] encodes both and stays.
//! - Its NDR strings end at the first NUL whatever their count says, which misreads xrdp's
//!   `Connect` and `GetStatusChange` calls; [`decode`] reads those two instead
//!   ([`super::RdpdrChannel`] puts it in front of IronRDP).
//! - It logs every decoded call, APDUs included, at DEBUG: `transitus_core::logging` caps the
//!   `ironrdp_rdpdr` target at INFO, so PINs in VERIFY APDUs never reach the log. This
//!   module logs no card data either.
//!
//! # What the server may do
//!
//! - It sees only the selected reader: listings hold that reader alone, a connect to another
//!   name fails with `SCARD_E_UNKNOWN_READER` and a status change for another reader reports
//!   `SCARD_STATE_UNKNOWN` without asking the local resource manager. The PnP notification
//!   pseudo-reader passes through (it tells that some reader came or went, not which).
//! - At most [`MAX_CONTEXTS`] contexts and [`MAX_CARDS`] card connections at once, at most
//!   [`MAX_READER_STATES`] readers per status change, [`MAX_COMMAND`] bytes per command APDU
//!   and [`MAX_RESPONSE`] per response whatever the server asks for, and [`QUEUE`] calls
//!   waiting per context or card (`SCARD_E_SERVER_TOO_BUSY` beyond).
//! - Its cache calls are answered from a bounded in-memory cache ([`MAX_CACHE_ITEMS`] items of
//!   at most [`MAX_CACHE_ITEM`] bytes, [`MAX_CACHE_BYTES`] in all, oldest dropped first) that
//!   is cleared when the card leaves or is reset and with the session.
//! - Reader control is limited to PIN entry on the reader ([`control`]).
//! - Contexts and card handles are numbers of our own, checked on every call (a handle must
//!   belong to the context it names); a direct connection (no card) is refused.
//!
//! # Servers
//!
//! Handles returned by `Connect` carry their context (MS-RDPESC 2.2.1.2, as FreeRDP and
//! IronRDP's encoder send them). xrdp 0.9.24 reads a `Connect_Return` as if that context were
//! empty and uses the context value as the card handle, so its later calls name a handle this
//! client never issued and get `SCARD_E_INVALID_HANDLE`: through xrdp the reader is listed and
//! connected, but APDUs do not reach the card (`tests/rdp_smartcard_e2e.rs`).
//!
//! The rest of MS-RDPESC this module needs from IronRDP is public, so the handler is a
//! candidate for upstreaming as an `RdpdrBackend` helper once proven.
//!
//! # Smart card sign-in without NLA
//!
//! Smart card NLA (PKINIT in CredSSP) is a no-go for now: IronRDP's `Credentials::SmartCard`
//! needs the card's private key in software, and sspi's real-card path cannot share this
//! application's PKCS#11 module (`docs/dev/design-notes.md`, RDP smart card NLA). The fallback
//! lives here, on the share: [`SmartCardShare::sign_in_without_nla`] marks the one session
//! that turns NLA off so the redirected card signs in at the server's own sign-in screen, where
//! the server asks for the PIN and sends it to the card as a VERIFY APDU through this module.
//! `RdpConfig` then offers TLS only, without auto-logon and without sending a password, for
//! that session alone; the caller shows the standing warning and applies the admin policy.

mod control;
mod decode;

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;

use self::control::{ControlCodes, ReaderControl};
pub(crate) use self::decode::lenient_call;
use ironrdp_core::{EncodeResult, WriteCursor, cast_length, ensure_size};
use ironrdp_pdu::utils::{CharacterSet, encoded_multistring_len, write_multistring_to_cursor};
use ironrdp_rdpdr::pdu::efs::{DeviceControlRequest, DeviceControlResponse, NtStatus};
use ironrdp_rdpdr::pdu::esc::{
    CardProtocol, CardState as WireCardState, CardStateFlags, ConnectCall, ConnectReturn,
    ControlCall, ControlReturn, EstablishContextReturn, GetAttribCall, GetAttribReturn,
    GetDeviceTypeIdReturn, GetReaderIconReturn, GetStatusChangeCall, GetStatusChangeReturn,
    LongReturn, ReadCacheCall, ReadCacheReturn, ReaderStateCommonCall, ReturnCode, ScardCall,
    ScardContext, ScardHandle, ScardIoCtlCode, StatusReturn, TransmitCall, TransmitReturn,
    WriteCacheCall, ndr, rpce,
};
use tokio::sync::mpsc;
use transitus_smartcard::redirect::{
    Canceller, CardDisposition, CardHost, CardIo, CardShare, CardState, HostCard, HostContext,
    PROTOCOL_T0, PROTOCOL_T1, PcscHost, ReaderWatch, ScardCode,
};

/// The RDPDR device id of the redirected reader (the shared folder has 1).
pub const SMARTCARD_DEVICE_ID: u32 = 2;
/// Contexts the server may hold at once.
pub const MAX_CONTEXTS: usize = 16;
/// Card connections the server may hold at once.
pub const MAX_CARDS: usize = 16;
/// Readers in one status-change call.
pub const MAX_READER_STATES: usize = 16;
/// The longest command APDU: extended length, 4 header + 3 Lc + 65535 data + 2 Le bytes.
pub const MAX_COMMAND: usize = 65_544;
/// The longest response APDU: 65536 data bytes and the status word.
pub const MAX_RESPONSE: usize = 65_538;
/// The largest `SCardControl` input or output (MS-RDPESC 2.2.2.20).
pub const MAX_CONTROL: usize = 66_560;
/// The largest reader or card attribute (MS-RDPESC 2.2.3.12).
pub const MAX_ATTRIB: usize = 65_536;
/// Calls waiting per context or card.
pub const QUEUE: usize = 32;
/// Cache items per session: a card keeps a few certificate containers and their metadata.
pub const MAX_CACHE_ITEMS: usize = 64;
/// The largest cache item (name and data): a certificate container is a few KiB.
pub const MAX_CACHE_ITEM: usize = 64 * 1024;
/// All cache items together, so a server cannot grow the cache past a few containers' worth.
pub const MAX_CACHE_BYTES: usize = 256 * 1024;
/// The pseudo-reader that reports readers coming and going.
const PNP_NOTIFICATION: &str = r"\\?PnP?\Notification";
/// `SCARD_READER_TYPE_USB`, what `SCardGetDeviceTypeId` reports for the reader.
const READER_TYPE_USB: u32 = 0x20;
/// `SCARD_SHARE_EXCLUSIVE`, `SCARD_SHARE_SHARED` (MS-RDPESC 2.2.6).
const SHARE_EXCLUSIVE: u32 = 1;
const SHARE_SHARED: u32 = 2;
/// A status-change timeout of `INFINITE`.
const INFINITE: u32 = u32::MAX;

/// The local reader a session redirects, and the resource manager it lives in.
#[derive(Clone)]
pub struct SmartCardShare {
    reader: String,
    host: Arc<dyn CardHost>,
    /// The session turns NLA off so the card signs in at the server's sign-in screen.
    sign_in: bool,
}

impl SmartCardShare {
    /// Redirects `reader` of the platform's PC/SC service.
    pub fn new(reader: impl Into<String>) -> Self {
        Self::with_host(reader, Arc::new(PcscHost))
    }

    /// Redirects `reader` of `host` (tests use a fake one).
    pub fn with_host(reader: impl Into<String>, host: Arc<dyn CardHost>) -> Self {
        Self {
            reader: reader.into(),
            host,
            sign_in: false,
        }
    }

    /// The name of the redirected reader.
    pub fn reader(&self) -> &str {
        &self.reader
    }

    /// The names of the local readers a session may redirect (none without a PC/SC service).
    pub fn local_readers() -> Vec<String> {
        PcscHost::reader_names()
    }
}

impl fmt::Debug for SmartCardShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmartCardShare")
            .field("reader", &self.reader)
            .field("sign_in_without_nla", &self.sign_in)
            .finish_non_exhaustive()
    }
}

impl PartialEq for SmartCardShare {
    fn eq(&self, other: &Self) -> bool {
        self.reader == other.reader
            && self.sign_in == other.sign_in
            && std::ptr::addr_eq(Arc::as_ptr(&self.host), Arc::as_ptr(&other.host))
    }
}

impl Eq for SmartCardShare {}

/// Response bytes of a card, printed as their length only.
#[derive(Clone, PartialEq, Eq)]
pub struct CardData(pub Vec<u8>);

impl fmt::Debug for CardData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CardData({} bytes)", self.0.len())
    }
}

/// The answer to one call, before it is encoded (MS-RDPESC 2.2.3).
#[derive(Clone, Debug, PartialEq)]
pub enum Answer {
    Long(ReturnCode),
    Context(ReturnCode, u32),
    Readers(ReturnCode, Vec<String>),
    States(ReturnCode, Vec<ReaderStateCommonCall>),
    Connect {
        code: ReturnCode,
        context: u32,
        handle: u32,
        protocol: u32,
    },
    Transmit(ReturnCode, CardData),
    Status {
        code: ReturnCode,
        reader: String,
        state: CardState,
        protocol: u32,
        atr: CardData,
    },
    DeviceType(ReturnCode),
    Cache(ReturnCode, CardData),
    Icon(ReturnCode),
    Control(ReturnCode, CardData),
    /// `size` set: only the length is reported (the call gave no buffer, or it was too small).
    Attrib {
        code: ReturnCode,
        data: CardData,
        size: Option<u32>,
    },
}

impl Answer {
    /// The return code the answer carries.
    pub fn code(&self) -> ReturnCode {
        match self {
            Self::Long(code)
            | Self::Context(code, _)
            | Self::Readers(code, _)
            | Self::States(code, _)
            | Self::Transmit(code, _)
            | Self::DeviceType(code)
            | Self::Cache(code, _)
            | Self::Icon(code)
            | Self::Control(code, _)
            | Self::Attrib { code, .. }
            | Self::Connect { code, .. }
            | Self::Status { code, .. } => *code,
        }
    }

    /// The same kind of answer carrying `code` and nothing else.
    fn failed(call: &ScardCall, code: ReturnCode) -> Self {
        match call {
            ScardCall::EstablishContextCall(_) => Self::Context(code, 0),
            ScardCall::ListReadersCall(_) => Self::Readers(code, Vec::new()),
            ScardCall::GetStatusChangeCall(call) => Self::States(
                code,
                call.states
                    .iter()
                    .map(|state| state.common.clone())
                    .collect(),
            ),
            ScardCall::ConnectCall(call) => Self::Connect {
                code,
                context: call.common.context.value(),
                handle: 0,
                protocol: 0,
            },
            ScardCall::TransmitCall(_) => Self::Transmit(code, CardData(Vec::new())),
            ScardCall::StatusCall(_) => Self::Status {
                code,
                reader: String::new(),
                state: CardState::Unknown,
                protocol: 0,
                atr: CardData(Vec::new()),
            },
            ScardCall::GetDeviceTypeIdCall(_) => Self::DeviceType(code),
            ScardCall::ReadCacheCall(_) => Self::Cache(code, CardData(Vec::new())),
            ScardCall::GetReaderIconCall(_) => Self::Icon(code),
            ScardCall::ControlCall(_) => Self::Control(code, CardData(Vec::new())),
            ScardCall::GetAttribCall(_) => Self::Attrib {
                code,
                data: CardData(Vec::new()),
                size: None,
            },
            _ => Self::Long(code),
        }
    }

    /// The device control response for `req`.
    fn into_response(self, req: DeviceControlRequest<ScardIoCtlCode>) -> DeviceControlResponse {
        let charset = charset(req.io_control_code);
        let body: Box<dyn rpce::Encode> = match self {
            Self::Long(code) => Box::new(LongReturn::new(code)),
            Self::Context(code, context) => Box::new(EstablishContextReturn::new(
                code,
                ScardContext::new(context),
            )),
            Self::Readers(code, readers) => Box::new(rpce::Pdu(ReaderList {
                code,
                readers,
                charset,
            })),
            Self::States(code, states) => Box::new(GetStatusChangeReturn::new(code, states)),
            Self::Connect {
                code,
                context,
                handle,
                protocol,
            } => Box::new(ConnectReturn::new(
                code,
                ScardHandle::new(ScardContext::new(context), handle),
                CardProtocol::from_bits_retain(protocol),
            )),
            Self::Transmit(code, data) => Box::new(TransmitReturn::new(code, None, data.0)),
            Self::Status {
                code,
                reader,
                state,
                protocol,
                atr,
            } => {
                let mut bytes = [0u8; 32];
                let len = atr.0.len().min(bytes.len());
                bytes[..len].copy_from_slice(&atr.0[..len]);
                let readers = if reader.is_empty() {
                    Vec::new()
                } else {
                    vec![reader]
                };
                Box::new(StatusReturn::new(
                    code,
                    readers,
                    wire_state(state),
                    CardProtocol::from_bits_retain(protocol),
                    bytes,
                    u32::try_from(len).unwrap_or(0),
                    charset,
                ))
            }
            Self::DeviceType(code) => Box::new(GetDeviceTypeIdReturn::new(code, READER_TYPE_USB)),
            Self::Cache(code, data) => Box::new(ReadCacheReturn::new(code, data.0)),
            Self::Icon(code) => Box::new(GetReaderIconReturn::new(code, Vec::new())),
            Self::Control(code, data) => Box::new(ControlReturn::new(code, data.0)),
            Self::Attrib {
                code,
                size: Some(size),
                ..
            } => Box::new(GetAttribReturn::attr_probe(code, size)),
            Self::Attrib { code, data, .. } => Box::new(GetAttribReturn::new(code, data.0)),
        };
        DeviceControlResponse::new(req, NtStatus::SUCCESS, Some(body))
    }
}

/// One answered call, on its way to the server.
pub type Reply = (DeviceControlRequest<ScardIoCtlCode>, Answer);

/// Encodes a reply for the RDPDR channel.
pub(crate) fn response((req, answer): Reply) -> DeviceControlResponse {
    answer.into_response(req)
}

/// `ListReaders_Return` in either character set (IronRDP's is UTF-16 only).
#[derive(Debug)]
struct ReaderList {
    code: ReturnCode,
    readers: Vec<String>,
    charset: CharacterSet,
}

impl rpce::HeaderlessEncode for ReaderList {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(ctx: "ListReaders_Return", in: dst, size: rpce::HeaderlessEncode::size(self));
        dst.write_u32(self.code.into());
        let length: u32 = cast_length!(
            "ListReaders_Return",
            "readers",
            encoded_multistring_len(&self.readers, self.charset)
        )?;
        let mut index = 0;
        ndr::encode_ptr(Some(length), &mut index, dst)?;
        dst.write_u32(length);
        write_multistring_to_cursor(dst, &self.readers, self.charset)
    }

    fn name(&self) -> &'static str {
        "ListReaders_Return"
    }

    fn size(&self) -> usize {
        4 + ndr::ptr_size(true) + 4 + encoded_multistring_len(&self.readers, self.charset)
    }
}

fn charset(code: ScardIoCtlCode) -> CharacterSet {
    match code {
        ScardIoCtlCode::ListReadersA | ScardIoCtlCode::StatusA => CharacterSet::Ansi,
        _ => CharacterSet::Unicode,
    }
}

fn wire_state(state: CardState) -> WireCardState {
    match state {
        CardState::Unknown => WireCardState::Unknown,
        CardState::Absent => WireCardState::Absent,
        CardState::Present => WireCardState::Present,
        CardState::Swallowed => WireCardState::Swallowed,
        CardState::Powered => WireCardState::Powered,
        CardState::Negotiable => WireCardState::Negotiable,
        CardState::Specific => WireCardState::SpecificMode,
    }
}

/// Every return code MS-RDPESC names, to map a local PC/SC code onto.
const RETURN_CODES: &[ReturnCode] = &[
    ReturnCode::Success,
    ReturnCode::InternalError,
    ReturnCode::Cancelled,
    ReturnCode::InvalidHandle,
    ReturnCode::InvalidParameter,
    ReturnCode::InvalidTarget,
    ReturnCode::NoMemory,
    ReturnCode::WaitedTooLong,
    ReturnCode::InsufficientBuffer,
    ReturnCode::UnknownReader,
    ReturnCode::Timeout,
    ReturnCode::SharingViolation,
    ReturnCode::NoSmartcard,
    ReturnCode::UnknownCard,
    ReturnCode::CantDispose,
    ReturnCode::ProtoMismatch,
    ReturnCode::NotReady,
    ReturnCode::InvalidValue,
    ReturnCode::SystemCancelled,
    ReturnCode::CommError,
    ReturnCode::UnknownError,
    ReturnCode::InvalidAtr,
    ReturnCode::NotTransacted,
    ReturnCode::ReaderUnavailable,
    ReturnCode::Shutdown,
    ReturnCode::PciTooSmall,
    ReturnCode::IccInstallation,
    ReturnCode::IccCreateorder,
    ReturnCode::UnsupportedFeature,
    ReturnCode::DirNotFound,
    ReturnCode::FileNotFound,
    ReturnCode::NoDir,
    ReturnCode::ReaderUnsupported,
    ReturnCode::DuplicateReader,
    ReturnCode::CardUnsupported,
    ReturnCode::NoService,
    ReturnCode::ServiceStopped,
    ReturnCode::Unexpected,
    ReturnCode::NoFile,
    ReturnCode::NoAccess,
    ReturnCode::WriteTooMany,
    ReturnCode::BadSeek,
    ReturnCode::InvalidChv,
    ReturnCode::UnknownResMsg,
    ReturnCode::NoSuchCertificate,
    ReturnCode::CertificateUnavailable,
    ReturnCode::NoReadersAvailable,
    ReturnCode::CommDataLost,
    ReturnCode::NoKeyContainer,
    ReturnCode::ServerTooBusy,
    ReturnCode::PinCacheExpired,
    ReturnCode::NoPinCache,
    ReturnCode::ReadOnlyCard,
    ReturnCode::UnsupportedCard,
    ReturnCode::UnresponsiveCard,
    ReturnCode::UnpoweredCard,
    ReturnCode::ResetCard,
    ReturnCode::RemovedCard,
    ReturnCode::SecurityViolation,
    ReturnCode::WrongChv,
    ReturnCode::ChvBlocked,
    ReturnCode::Eof,
    ReturnCode::CancelledByUser,
    ReturnCode::CardNotAuthenticated,
    ReturnCode::CacheItemNotFound,
    ReturnCode::CacheItemStale,
    ReturnCode::CacheItemTooBig,
];

/// The wire return code of a local PC/SC code; one MS-RDPESC does not name is an unknown error.
pub fn return_code(code: ScardCode) -> ReturnCode {
    RETURN_CODES
        .iter()
        .copied()
        .find(|known| u32::from(*known) == code.0)
        .unwrap_or(ReturnCode::UnknownError)
}

fn outcome(result: Result<(), ScardCode>) -> ReturnCode {
    result.map_or_else(return_code, |()| ReturnCode::Success)
}

/// Where the answers go.
type Replies = mpsc::UnboundedSender<Reply>;

fn reply(replies: &Replies, req: DeviceControlRequest<ScardIoCtlCode>, answer: Answer) {
    // The session is gone when this fails; nobody is waiting for the answer then.
    let _ = replies.send((req, answer));
}

/// A call for a context thread.
struct ContextJob {
    req: DeviceControlRequest<ScardIoCtlCode>,
    call: ScardCall,
}

struct ContextSlot {
    jobs: mpsc::Sender<ContextJob>,
    cancel: Arc<OnceLock<Canceller>>,
}

impl ContextSlot {
    fn cancel(&self) {
        if let Some(cancel) = self.cancel.get() {
            cancel();
        }
    }
}

/// A call for a card thread.
struct CardJob {
    req: DeviceControlRequest<ScardIoCtlCode>,
    op: CardOp,
}

enum CardOp {
    Begin,
    End(CardDisposition),
    Disconnect(CardDisposition),
    Transmit(TransmitCall),
    Status,
    Control(ControlCall),
    GetAttrib(GetAttribCall),
}

struct CardSlot {
    context: u32,
    jobs: mpsc::Sender<CardJob>,
}

/// The server's view of the redirected reader: routes each call to the thread that runs it
/// (see the module docs). Lives in the RDPDR backend of one connection.
pub(crate) struct SmartCardRedirect {
    reader: Arc<str>,
    host: Arc<dyn CardHost>,
    replies: Replies,
    contexts: HashMap<u32, ContextSlot>,
    cards: HashMap<u32, CardSlot>,
    cache: CardCache,
    next_id: u32,
    codes: ControlCodes,
}

impl fmt::Debug for SmartCardRedirect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmartCardRedirect")
            .field("contexts", &self.contexts.len())
            .field("cards", &self.cards.len())
            .finish_non_exhaustive()
    }
}

impl SmartCardRedirect {
    pub(crate) fn new(share: &SmartCardShare, replies: Replies) -> Self {
        Self::with_control_codes(share, replies, ControlCodes::local())
    }

    /// A redirect whose local PC/SC service numbers control codes as `codes` says.
    pub(crate) fn with_control_codes(
        share: &SmartCardShare,
        replies: Replies,
        codes: ControlCodes,
    ) -> Self {
        Self {
            reader: Arc::from(share.reader.as_str()),
            host: share.host.clone(),
            replies,
            contexts: HashMap::new(),
            cards: HashMap::new(),
            cache: CardCache::default(),
            next_id: 1,
            codes,
        }
    }

    /// Takes one decoded call; its answer arrives on the reply channel.
    pub(crate) fn call(&mut self, req: DeviceControlRequest<ScardIoCtlCode>, call: ScardCall) {
        if let Some(answer) = self.dispatch(&req, call) {
            reply(&self.replies, req, answer);
        }
    }

    /// Answers `call` at once, or hands it to a thread (`None`).
    fn dispatch(
        &mut self,
        req: &DeviceControlRequest<ScardIoCtlCode>,
        call: ScardCall,
    ) -> Option<Answer> {
        let code = req.io_control_code;
        let answer = match &call {
            ScardCall::AccessStartedEventCall(_) => Answer::Long(ReturnCode::Success),
            ScardCall::EstablishContextCall(_) => return self.establish(req.clone(), call),
            ScardCall::ContextCall(context) => {
                let context = context.context.value();
                let known = self.contexts.contains_key(&context);
                let result = match code {
                    ScardIoCtlCode::ReleaseContext if known => {
                        self.release(context);
                        ReturnCode::Success
                    }
                    ScardIoCtlCode::Cancel if known => {
                        self.contexts[&context].cancel();
                        ReturnCode::Success
                    }
                    ScardIoCtlCode::IsValidContext if known => ReturnCode::Success,
                    _ => ReturnCode::InvalidHandle,
                };
                Answer::Long(result)
            }
            ScardCall::ListReadersCall(list) => {
                let context = list.context.value();
                return self.route_to_context(context, req.clone(), call);
            }
            ScardCall::GetStatusChangeCall(change) => {
                if change.states.len() > MAX_READER_STATES {
                    Answer::failed(&call, ReturnCode::InvalidParameter)
                } else {
                    let context = change.context.value();
                    return self.route_to_context(context, req.clone(), call);
                }
            }
            ScardCall::ConnectCall(_) => return self.connect(req.clone(), call),
            ScardCall::HCardAndDispositionCall(card) => {
                let disposition = CardDisposition::from_wire(card.disposition);
                let op = match code {
                    ScardIoCtlCode::BeginTransaction => CardOp::Begin,
                    ScardIoCtlCode::EndTransaction => CardOp::End(disposition),
                    _ => CardOp::Disconnect(disposition),
                };
                return self.route_to_card(&card.handle, req.clone(), op, &call);
            }
            ScardCall::TransmitCall(transmit) => {
                let handle = transmit.handle;
                return self.route_to_card(
                    &handle,
                    req.clone(),
                    CardOp::Transmit(transmit.clone()),
                    &call,
                );
            }
            ScardCall::StatusCall(status) => {
                return self.route_to_card(&status.handle, req.clone(), CardOp::Status, &call);
            }
            ScardCall::ControlCall(control) => {
                let handle = control.handle;
                return self.route_to_card(
                    &handle,
                    req.clone(),
                    CardOp::Control(control.clone()),
                    &call,
                );
            }
            ScardCall::GetAttribCall(attrib) => {
                let handle = attrib.handle;
                return self.route_to_card(
                    &handle,
                    req.clone(),
                    CardOp::GetAttrib(attrib.clone()),
                    &call,
                );
            }
            ScardCall::GetDeviceTypeIdCall(device) => {
                Answer::DeviceType(if !self.contexts.contains_key(&device.context.value()) {
                    ReturnCode::InvalidHandle
                } else if device.reader_name == *self.reader {
                    ReturnCode::Success
                } else {
                    ReturnCode::UnknownReader
                })
            }
            ScardCall::ReadCacheCall(read) => {
                if self.contexts.contains_key(&read.common.context.value()) {
                    self.cache.read(read)
                } else {
                    Answer::failed(&call, ReturnCode::InvalidHandle)
                }
            }
            ScardCall::WriteCacheCall(write) => Answer::Long(
                if self.contexts.contains_key(&write.common.context.value()) {
                    self.cache.write(write)
                } else {
                    ReturnCode::InvalidHandle
                },
            ),
            ScardCall::GetReaderIconCall(_) => Answer::Icon(ReturnCode::UnsupportedFeature),
            // Decoded by IronRDP but not implemented here (see the module docs).
            ScardCall::ListReaderGroupsCall(_)
            | ScardCall::LocateCardsCall(_)
            | ScardCall::LocateCardsByAtrCall(_)
            | ScardCall::ReconnectCall(_)
            | ScardCall::StateCall(_)
            | ScardCall::SetAttribCall(_)
            | ScardCall::GetTransmitCountCall(_)
            | ScardCall::ContextAndStringCall(_)
            | ScardCall::ContextAndTwoStringCall(_)
            | ScardCall::Unsupported => Answer::Long(ReturnCode::UnsupportedFeature),
        };
        Some(answer)
    }

    /// A new id for a context or card, not in use by either.
    fn allocate(&mut self) -> u32 {
        loop {
            let id = self.next_id;
            self.next_id = self.next_id.checked_add(1).unwrap_or(1);
            if id != 0 && !self.contexts.contains_key(&id) && !self.cards.contains_key(&id) {
                return id;
            }
        }
    }

    fn establish(
        &mut self,
        req: DeviceControlRequest<ScardIoCtlCode>,
        call: ScardCall,
    ) -> Option<Answer> {
        self.prune();
        if self.contexts.len() >= MAX_CONTEXTS {
            return Some(Answer::failed(&call, ReturnCode::NoMemory));
        }
        let id = self.allocate();
        let (jobs, queue) = mpsc::channel(QUEUE);
        let cancel = Arc::new(OnceLock::new());
        let worker = ContextWorker {
            id,
            reader: self.reader.clone(),
            replies: self.replies.clone(),
            cancel: cancel.clone(),
            cache: self.cache.clone(),
        };
        let host = self.host.clone();
        let spawned = thread::Builder::new()
            .name("rdp-scard-context".into())
            .spawn(move || worker.run(host.as_ref(), req, queue));
        if spawned.is_err() {
            return Some(Answer::failed(&call, ReturnCode::NoMemory));
        }
        self.contexts.insert(id, ContextSlot { jobs, cancel });
        None
    }

    fn release(&mut self, context: u32) {
        if let Some(slot) = self.contexts.remove(&context) {
            slot.cancel();
        }
        // Dropping the queues ends the card threads, which disconnect leaving the card.
        self.cards.retain(|_, card| card.context != context);
    }

    /// Forgets contexts that could not be established and connections that failed: their
    /// threads have ended, so they must not count against the limits.
    fn prune(&mut self) {
        self.contexts.retain(|_, slot| !slot.jobs.is_closed());
        let contexts = &self.contexts;
        self.cards
            .retain(|_, card| !card.jobs.is_closed() && contexts.contains_key(&card.context));
    }

    fn route_to_context(
        &mut self,
        context: u32,
        req: DeviceControlRequest<ScardIoCtlCode>,
        call: ScardCall,
    ) -> Option<Answer> {
        let Some(slot) = self.contexts.get(&context) else {
            return Some(Answer::failed(&call, ReturnCode::InvalidHandle));
        };
        match slot.jobs.try_send(ContextJob { req, call }) {
            Ok(()) => None,
            Err(mpsc::error::TrySendError::Full(job)) => {
                Some(Answer::failed(&job.call, ReturnCode::ServerTooBusy))
            }
            Err(mpsc::error::TrySendError::Closed(job)) => {
                // Its context could not be established.
                self.contexts.remove(&context);
                Some(Answer::failed(&job.call, ReturnCode::InvalidHandle))
            }
        }
    }

    fn connect(
        &mut self,
        req: DeviceControlRequest<ScardIoCtlCode>,
        call: ScardCall,
    ) -> Option<Answer> {
        let ScardCall::ConnectCall(connect) = &call else {
            return None;
        };
        let context = connect.common.context.value();
        if !self.contexts.contains_key(&context) {
            return Some(Answer::failed(&call, ReturnCode::InvalidHandle));
        }
        if connect.reader != *self.reader {
            return Some(Answer::failed(&call, ReturnCode::UnknownReader));
        }
        self.prune();
        if self.cards.len() >= MAX_CARDS {
            return Some(Answer::failed(&call, ReturnCode::NoMemory));
        }
        let handle = self.allocate();
        let (jobs, queue) = mpsc::channel(QUEUE);
        let worker = CardWorker {
            context,
            handle,
            replies: self.replies.clone(),
            cache: self.cache.clone(),
            codes: self.codes,
        };
        let host = self.host.clone();
        let connect = connect.clone();
        let spawned = thread::Builder::new()
            .name("rdp-scard-card".into())
            .spawn(move || worker.run(host.as_ref(), req, &connect, queue));
        if spawned.is_err() {
            return Some(Answer::failed(&call, ReturnCode::NoMemory));
        }
        self.cards.insert(handle, CardSlot { context, jobs });
        None
    }

    fn route_to_card(
        &mut self,
        handle: &ScardHandle,
        req: DeviceControlRequest<ScardIoCtlCode>,
        op: CardOp,
        call: &ScardCall,
    ) -> Option<Answer> {
        let id = handle.value();
        let Some(slot) = self
            .cards
            .get(&id)
            .filter(|slot| slot.context == handle.context().value())
        else {
            return Some(Answer::failed(call, ReturnCode::InvalidHandle));
        };
        let disconnect = matches!(op, CardOp::Disconnect(_));
        let sent = slot.jobs.try_send(CardJob { req, op });
        if disconnect {
            self.cards.remove(&id);
        }
        match sent {
            Ok(()) => None,
            Err(mpsc::error::TrySendError::Full(_)) => {
                Some(Answer::failed(call, ReturnCode::ServerTooBusy))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.cards.remove(&id);
                Some(Answer::failed(call, ReturnCode::InvalidHandle))
            }
        }
    }
}

impl Drop for SmartCardRedirect {
    fn drop(&mut self) {
        // Ends blocked status changes so the threads see their queues closed.
        for slot in self.contexts.values() {
            slot.cancel();
        }
        self.cache.clear();
    }
}

/// The thread of one server context: establishes a local context, then lists readers and
/// waits for status changes until the context is released.
struct ContextWorker {
    id: u32,
    reader: Arc<str>,
    replies: Replies,
    cancel: Arc<OnceLock<Canceller>>,
    cache: CardCache,
}

impl ContextWorker {
    fn run(
        self,
        host: &dyn CardHost,
        establish: DeviceControlRequest<ScardIoCtlCode>,
        mut queue: mpsc::Receiver<ContextJob>,
    ) {
        let context = match host.establish() {
            Ok(context) => context,
            Err(code) => {
                reply(
                    &self.replies,
                    establish,
                    Answer::Context(return_code(code), 0),
                );
                return;
            }
        };
        let _ = self.cancel.set(context.canceller());
        reply(
            &self.replies,
            establish,
            Answer::Context(ReturnCode::Success, self.id),
        );
        while let Some(job) = queue.blocking_recv() {
            let answer = match &job.call {
                ScardCall::ListReadersCall(_) => self.list(context.as_ref()),
                ScardCall::GetStatusChangeCall(call) => self.status_change(context.as_ref(), call),
                _ => Answer::failed(&job.call, ReturnCode::InternalError),
            };
            reply(&self.replies, job.req, answer);
        }
    }

    /// The local readers, less every one but the redirected reader.
    fn list(&self, context: &dyn HostContext) -> Answer {
        match context.list_readers() {
            Ok(readers) if readers.iter().any(|name| **name == *self.reader) => {
                Answer::Readers(ReturnCode::Success, vec![self.reader.to_string()])
            }
            Ok(_) => Answer::Readers(ReturnCode::NoReadersAvailable, Vec::new()),
            Err(code) => Answer::Readers(return_code(code), Vec::new()),
        }
    }

    /// Waits for the redirected reader (and the PnP pseudo-reader); another reader is reported
    /// unknown without asking the local resource manager.
    fn status_change(&self, context: &dyn HostContext, call: &GetStatusChangeCall) -> Answer {
        let mut states: Vec<ReaderStateCommonCall> = call
            .states
            .iter()
            .map(|state| state.common.clone())
            .collect();
        let mut watched = Vec::new();
        let mut watches = Vec::new();
        let mut hidden_changed = false;
        for (index, state) in call.states.iter().enumerate() {
            if state.reader == *self.reader || state.reader == PNP_NOTIFICATION {
                watched.push(index);
                watches.push(ReaderWatch::new(
                    state.reader.clone(),
                    state.common.current_state.bits(),
                ));
            } else {
                let unknown = CardStateFlags::SCARD_STATE_UNKNOWN;
                let changed = !state.common.current_state.contains(unknown);
                hidden_changed |= changed;
                states[index].event_state = if changed {
                    unknown | CardStateFlags::SCARD_STATE_CHANGED
                } else {
                    unknown
                };
            }
        }
        if watches.is_empty() {
            let code = if hidden_changed {
                ReturnCode::Success
            } else {
                ReturnCode::Timeout
            };
            return Answer::States(code, states);
        }
        // A change to report already: look at the watched readers without waiting.
        let timeout = match call.timeout {
            _ if hidden_changed => Some(Duration::ZERO),
            INFINITE => None,
            millis => Some(Duration::from_millis(u64::from(millis))),
        };
        let result = context.get_status_change(timeout, &mut watches);
        let code = match result {
            Err(code) if hidden_changed && code == ScardCode::TIMEOUT => {
                for &index in &watched {
                    states[index].event_state = states[index].current_state;
                }
                return Answer::States(ReturnCode::Success, states);
            }
            Err(code) => return Answer::States(return_code(code), states),
            Ok(()) => ReturnCode::Success,
        };
        for (index, watch) in watched.into_iter().zip(watches) {
            let state = &mut states[index];
            state.event_state = CardStateFlags::from_bits_retain(watch.event_state);
            let len = watch.atr.len().min(state.atr.len());
            state.atr = [0; 36];
            state.atr[..len].copy_from_slice(&watch.atr[..len]);
            state.atr_length = u32::try_from(len).unwrap_or(0);
            // The card left: what the server cached about it goes with it.
            if call.states[index].reader == *self.reader
                && state
                    .event_state
                    .contains(CardStateFlags::SCARD_STATE_EMPTY)
            {
                self.cache.clear();
            }
        }
        Answer::States(code, states)
    }
}

/// What the server caches about the card (MS-RDPESC 2.2.2.26, 2.2.2.28), per session: items
/// are named by the card's identifier and a lookup name, each with a freshness counter. The
/// server treats a miss as "read the card", so the cache only saves it work. Items go when the
/// card leaves or is reset, and with the session.
#[derive(Clone, Default)]
struct CardCache(Arc<Mutex<CacheItems>>);

#[derive(Default)]
struct CacheItems {
    /// Oldest first.
    items: VecDeque<CacheItem>,
    bytes: usize,
}

struct CacheItem {
    card: Vec<u8>,
    name: String,
    freshness: u32,
    data: Vec<u8>,
}

impl CacheItem {
    fn size(&self) -> usize {
        self.name.len() + self.data.len()
    }

    fn is(&self, card: &[u8], name: &str) -> bool {
        self.card == card && self.name == name
    }
}

impl CardCache {
    fn lock(&self) -> MutexGuard<'_, CacheItems> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The item when it is at least as fresh as the call asks.
    fn read(&self, call: &ReadCacheCall) -> Answer {
        let common = &call.common;
        let cache = self.lock();
        let found = cache
            .items
            .iter()
            .find(|item| item.is(&common.card_uuid, &call.lookup_name))
            .filter(|item| item.freshness >= common.freshness_counter);
        match found {
            Some(item) => Answer::Cache(ReturnCode::Success, CardData(item.data.clone())),
            None => Answer::Cache(ReturnCode::CacheItemNotFound, CardData(Vec::new())),
        }
    }

    /// Stores the item unless the stored one is fresher, dropping the oldest items to make room.
    fn write(&self, call: &WriteCacheCall) -> ReturnCode {
        let common = &call.common;
        let item = CacheItem {
            card: common.card_uuid.clone(),
            name: call.lookup_name.clone(),
            freshness: common.freshness_counter,
            data: common.data.clone(),
        };
        if item.size() > MAX_CACHE_ITEM {
            return ReturnCode::CacheItemTooBig;
        }
        let mut cache = self.lock();
        if let Some(at) = cache
            .items
            .iter()
            .position(|old| old.is(&item.card, &item.name))
        {
            if cache.items[at].freshness > item.freshness {
                return ReturnCode::Success;
            }
            if let Some(old) = cache.items.remove(at) {
                cache.bytes -= old.size();
            }
        }
        while cache.items.len() >= MAX_CACHE_ITEMS || cache.bytes + item.size() > MAX_CACHE_BYTES {
            let Some(old) = cache.items.pop_front() else {
                break;
            };
            cache.bytes -= old.size();
        }
        cache.bytes += item.size();
        cache.items.push_back(item);
        ReturnCode::Success
    }

    fn clear(&self) {
        let mut cache = self.lock();
        cache.items.clear();
        cache.bytes = 0;
    }

    /// Clears the cache when the card is not left as it was.
    fn released(&self, disposition: CardDisposition) {
        if disposition != CardDisposition::Leave {
            self.clear();
        }
    }
}

/// The thread of one card connection: its own local context and card, and the transaction
/// the server holds open.
struct CardWorker {
    context: u32,
    handle: u32,
    replies: Replies,
    cache: CardCache,
    codes: ControlCodes,
}

impl CardWorker {
    fn run(
        self,
        host: &dyn CardHost,
        req: DeviceControlRequest<ScardIoCtlCode>,
        call: &ConnectCall,
        mut queue: mpsc::Receiver<CardJob>,
    ) {
        let connect = |code: ReturnCode, handle: u32, protocol: u32| Answer::Connect {
            code,
            context: self.context,
            handle,
            protocol,
        };
        let connected = match (call.common.share_mode, requested_protocols(call)) {
            (SHARE_SHARED | SHARE_EXCLUSIVE, None) => Err(ReturnCode::ProtoMismatch),
            (share @ (SHARE_SHARED | SHARE_EXCLUSIVE), Some(protocols)) => {
                let share = if share == SHARE_SHARED {
                    CardShare::Shared
                } else {
                    CardShare::Exclusive
                };
                host.establish()
                    .and_then(|context| {
                        let (card, protocol) = context.connect(&call.reader, share, protocols)?;
                        Ok((context, card, protocol))
                    })
                    .map_err(return_code)
            }
            // Direct connections (reader control without a card) are not offered.
            _ => Err(ReturnCode::UnsupportedFeature),
        };
        let (_context, mut card, protocol) = match connected {
            Ok(connected) => connected,
            Err(code) => {
                reply(&self.replies, req, connect(code, 0, 0));
                return;
            }
        };
        reply(
            &self.replies,
            req,
            connect(ReturnCode::Success, self.handle, protocol),
        );
        let mut control = ReaderControl::new(self.codes);
        while let Some(job) = queue.blocking_recv() {
            match job.op {
                CardOp::Begin => {
                    let transaction =
                        self.transaction(card.as_mut(), job.req, &mut queue, &mut control);
                    if let Some(disconnect) = transaction {
                        let (req, disposition) = disconnect;
                        let code = self.disconnect(card, disposition);
                        reply(&self.replies, req, Answer::Long(code));
                        return;
                    }
                }
                CardOp::End(_) => {
                    reply(
                        &self.replies,
                        job.req,
                        Answer::Long(ReturnCode::NotTransacted),
                    );
                }
                CardOp::Disconnect(disposition) => {
                    let code = self.disconnect(card, disposition);
                    reply(&self.replies, job.req, Answer::Long(code));
                    return;
                }
                op => {
                    let answer = io(card.as_ref(), op, &mut control);
                    reply(&self.replies, job.req, answer);
                }
            }
        }
    }

    /// Disconnects `card`; one that is reset, unpowered or ejected loses its cache items.
    fn disconnect(&self, card: Box<dyn HostCard>, disposition: CardDisposition) -> ReturnCode {
        self.cache.released(disposition);
        outcome(card.disconnect(disposition))
    }

    /// Holds a transaction from `begin` until the server ends it. Returns the disconnect that
    /// ended it early, if one did.
    fn transaction(
        &self,
        card: &mut dyn HostCard,
        begin: DeviceControlRequest<ScardIoCtlCode>,
        queue: &mut mpsc::Receiver<CardJob>,
        control: &mut ReaderControl,
    ) -> Option<(DeviceControlRequest<ScardIoCtlCode>, CardDisposition)> {
        let mut begin = Some(begin);
        let mut end = None;
        let mut disconnect = None;
        let replies = &self.replies;
        let result = card.transaction(&mut |card: &dyn CardIo| {
            if let Some(req) = begin.take() {
                reply(replies, req, Answer::Long(ReturnCode::Success));
            }
            // Nested begins on the same handle are counted, not taken again.
            let mut depth = 0usize;
            while let Some(job) = queue.blocking_recv() {
                match job.op {
                    CardOp::Begin => {
                        depth += 1;
                        reply(replies, job.req, Answer::Long(ReturnCode::Success));
                    }
                    CardOp::End(_) if depth > 0 => {
                        depth -= 1;
                        reply(replies, job.req, Answer::Long(ReturnCode::Success));
                    }
                    CardOp::End(disposition) => {
                        end = Some(job.req);
                        self.cache.released(disposition);
                        return disposition;
                    }
                    CardOp::Disconnect(disposition) => {
                        disconnect = Some((job.req, disposition));
                        return CardDisposition::Leave;
                    }
                    op => reply(replies, job.req, io(card, op, control)),
                }
            }
            CardDisposition::Leave
        });
        match (begin, end) {
            // It never began.
            (Some(req), _) => reply(replies, req, Answer::Long(outcome(result))),
            (None, Some(req)) => reply(replies, req, Answer::Long(outcome(result))),
            (None, None) => {}
        }
        disconnect
    }
}

/// The `SCARD_PROTOCOL_T0`/`T1` bits a connect may use: all of them for "default" or "any",
/// `None` when the server asks for none of them (raw only).
fn requested_protocols(call: &ConnectCall) -> Option<u32> {
    const DEFAULT: u32 = 0x8000_0000;
    let asked = call.common.preferred_protocols.bits();
    let usable = asked & (PROTOCOL_T0 | PROTOCOL_T1);
    if asked == 0 || asked & DEFAULT != 0 {
        Some(PROTOCOL_T0 | PROTOCOL_T1)
    } else if usable == 0 {
        None
    } else {
        Some(usable)
    }
}

/// A card call that needs no transaction bookkeeping.
fn io(card: &dyn CardIo, op: CardOp, control: &mut ReaderControl) -> Answer {
    match op {
        CardOp::Transmit(call) => {
            if call.send_buffer.len() > MAX_COMMAND {
                return Answer::Transmit(ReturnCode::InvalidParameter, CardData(Vec::new()));
            }
            let room = if call.recv_buffer_is_null {
                MAX_RESPONSE
            } else {
                usize::try_from(call.recv_length).map_or(MAX_RESPONSE, |len| len.min(MAX_RESPONSE))
            };
            match card.transmit(&call.send_buffer, room) {
                Ok(response) => Answer::Transmit(ReturnCode::Success, CardData(response)),
                Err(code) => Answer::Transmit(return_code(code), CardData(Vec::new())),
            }
        }
        CardOp::Status => match card.status() {
            Ok(status) => Answer::Status {
                code: ReturnCode::Success,
                reader: status.reader,
                state: status.state,
                protocol: status.protocol,
                atr: CardData(status.atr),
            },
            Err(code) => Answer::Status {
                code: return_code(code),
                reader: String::new(),
                state: CardState::Unknown,
                protocol: 0,
                atr: CardData(Vec::new()),
            },
        },
        CardOp::Control(call) => control.control(card, &call),
        CardOp::GetAttrib(call) => {
            let failed = |code| Answer::Attrib {
                code,
                data: CardData(Vec::new()),
                size: None,
            };
            let value = match card.get_attrib(call.attr_id, MAX_ATTRIB) {
                Ok(value) => value,
                Err(code) => return failed(return_code(code)),
            };
            let size = u32::try_from(value.len()).unwrap_or(u32::MAX);
            if call.attr_is_null {
                Answer::Attrib {
                    code: ReturnCode::Success,
                    data: CardData(Vec::new()),
                    size: Some(size),
                }
            } else if size > call.attr_length {
                Answer::Attrib {
                    code: ReturnCode::InsufficientBuffer,
                    data: CardData(Vec::new()),
                    size: Some(size),
                }
            } else {
                Answer::Attrib {
                    code: ReturnCode::Success,
                    data: CardData(value),
                    size: None,
                }
            }
        }
        CardOp::Begin | CardOp::End(_) | CardOp::Disconnect(_) => {
            Answer::Long(ReturnCode::InternalError)
        }
    }
}

// ---- Smart card sign-in without NLA (the smart card NLA fallback) ----

impl SmartCardShare {
    /// This share with the session's NLA turned off, so the card signs in at the server's
    /// sign-in screen (see the module docs). Only the session holding this share is affected.
    #[must_use]
    pub fn sign_in_without_nla(mut self) -> Self {
        self.sign_in = true;
        self
    }

    /// Whether the session signs in with this card, NLA off.
    pub fn signs_in_without_nla(&self) -> bool {
        self.sign_in
    }
}

#[cfg(test)]
#[path = "smartcard/tests.rs"]
mod tests;
