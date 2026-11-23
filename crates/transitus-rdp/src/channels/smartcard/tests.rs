//! MS-RDPESC handler tests against a fake resource manager with two readers, one holding a
//! card whose PIN is `123456` (a VERIFY APDU answers `90 00` or `63 Cx`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};

use ironrdp_core::encode_vec;
use ironrdp_rdpdr::pdu::RdpdrPdu;
use ironrdp_rdpdr::pdu::efs::{DeviceIoRequest, MajorFunction, MinorFunction};
use ironrdp_rdpdr::pdu::esc::{
    ConnectCommon, ContextCall, ControlCall, EstablishContextCall, GetAttribCall,
    GetDeviceTypeIdCall, HCardAndDispositionCall, ListReadersCall, ReadCacheCommon, ReaderState,
    SCardIORequest, Scope, StatusCall, WriteCacheCommon,
};
use transitus_smartcard::redirect::{CardStatusInfo, ScardResult};

use super::*;

const SELECTED: &str = "Selected Reader 0";
const OTHER: &str = "Other Reader 1";
const PIN: &[u8] = b"123456";
const ATR: &[u8] = &[0x3B, 0x8C, 0x80, 0x01];
const STEP: Duration = Duration::from_secs(5);

/// What the fake saw, in order (never APDU contents).
type Log = Arc<Mutex<Vec<String>>>;

#[derive(Debug, Default)]
struct FakeHost {
    log: Log,
    /// The card has been taken out of the selected reader.
    removed: Arc<AtomicBool>,
}

impl FakeHost {
    fn log(&self) -> Vec<String> {
        self.log.lock().expect("log").clone()
    }
}

impl CardHost for FakeHost {
    fn establish(&self) -> ScardResult<Box<dyn HostContext>> {
        Ok(Box::new(FakeContext {
            log: self.log.clone(),
            removed: self.removed.clone(),
            cancelled: Arc::new((Mutex::new(false), Condvar::new())),
        }))
    }
}

struct FakeContext {
    log: Log,
    removed: Arc<AtomicBool>,
    cancelled: Arc<(Mutex<bool>, Condvar)>,
}

impl FakeContext {
    fn note(&self, entry: String) {
        self.log.lock().expect("log").push(entry);
    }
}

const PRESENT: u32 = 0x20;
const EMPTY: u32 = 0x10;

impl HostContext for FakeContext {
    fn canceller(&self) -> Canceller {
        let cancelled = self.cancelled.clone();
        Box::new(move || {
            *cancelled.0.lock().expect("cancel") = true;
            cancelled.1.notify_all();
        })
    }

    fn list_readers(&self) -> ScardResult<Vec<String>> {
        Ok(vec![SELECTED.to_owned(), OTHER.to_owned()])
    }

    /// The selected reader holds a card; a caller that knows that waits until cancelled.
    fn get_status_change(
        &self,
        timeout: Option<Duration>,
        readers: &mut [ReaderWatch],
    ) -> ScardResult<()> {
        let names: Vec<_> = readers.iter().map(|watch| watch.reader.clone()).collect();
        self.note(format!("status change {names:?}"));
        for watch in readers.iter_mut() {
            assert_ne!(watch.reader, OTHER, "the other reader reached PC/SC");
            if watch.reader == SELECTED
                && watch.current_state & PRESENT != 0
                && self.removed.load(Ordering::SeqCst)
            {
                watch.event_state = EMPTY | 0x2 | (1 << 16);
                return Ok(());
            }
            if watch.reader == SELECTED && watch.current_state & PRESENT == 0 {
                watch.event_state = PRESENT | 0x2 | (1 << 16);
                watch.atr = ATR.to_vec();
                return Ok(());
            }
        }
        let (lock, wake) = &*self.cancelled;
        let guard = lock.lock().expect("cancel");
        let limit = timeout.unwrap_or(Duration::from_secs(60));
        let (mut guard, _) = wake
            .wait_timeout_while(guard, limit, |cancelled| !*cancelled)
            .expect("wait");
        if std::mem::take(&mut *guard) {
            Err(ScardCode::CANCELLED)
        } else {
            Err(ScardCode::TIMEOUT)
        }
    }

    fn connect(
        &self,
        reader: &str,
        share: CardShare,
        protocols: u32,
    ) -> ScardResult<(Box<dyn HostCard>, u32)> {
        self.note(format!("connect {reader} {share:?} {protocols}"));
        assert_eq!(
            reader, SELECTED,
            "a connect to another reader reached PC/SC"
        );
        Ok((
            Box::new(FakeCard {
                log: self.log.clone(),
                tries: 3,
            }),
            PROTOCOL_T1,
        ))
    }
}

struct FakeCard {
    log: Log,
    tries: u8,
}

impl FakeCard {
    fn note(&self, entry: &str) {
        self.log.lock().expect("log").push(entry.to_owned());
    }
}

impl CardIo for FakeCard {
    fn transmit(&self, command: &[u8], max_response: usize) -> ScardResult<Vec<u8>> {
        self.note("transmit");
        let response = match command {
            [0x00, 0x20, 0x00, 0x80, 0x06, pin @ ..] if pin == PIN => vec![0x90, 0x00],
            [0x00, 0x20, ..] => vec![0x63, 0xC0 | self.tries.saturating_sub(1)],
            [0x00, 0xCB, ..] => vec![0xAB; 300].into_iter().chain([0x90, 0x00]).collect(),
            _ => vec![0x6D, 0x00],
        };
        if response.len() > max_response {
            return Err(ScardCode(0x8010_0008));
        }
        Ok(response)
    }

    fn status(&self) -> ScardResult<CardStatusInfo> {
        Ok(CardStatusInfo {
            reader: SELECTED.to_owned(),
            state: CardState::Specific,
            protocol: PROTOCOL_T1,
            atr: ATR.to_vec(),
        })
    }

    fn control(&self, code: u32, input: &[u8], max_response: usize) -> ScardResult<Vec<u8>> {
        self.note(&format!("control {code:#x}"));
        let features = match code {
            GET_FEATURE => Some(FEATURES),
            LITE_GET_FEATURE => Some(LITE_FEATURES),
            _ => None,
        };
        match features {
            Some(list) if list.len() <= max_response => Ok(list.to_vec()),
            Some(_) => Err(ScardCode(0x8010_0008)),
            // The reader carries out every code it knows, offered or not; an echo of the input
            // stands in for a verify on the reader.
            None if READER_CODES.contains(&code) => Ok(input.to_vec()),
            None => Err(ScardCode::UNSUPPORTED_FEATURE),
        }
    }

    fn get_attrib(&self, attribute: u32, max_len: usize) -> ScardResult<Vec<u8>> {
        self.note("get_attrib");
        match attribute {
            VENDOR_NAME => Ok(VENDOR.iter().copied().take(max_len).collect()),
            _ => Err(ScardCode::UNSUPPORTED_FEATURE),
        }
    }
}

/// A PIN pad reader's feature query (CM_IOCTL_GET_FEATURE_REQUEST), in the Windows and the
/// pcsc-lite numbering.
const GET_FEATURE: u32 = 0x0031_3520;
const LITE_GET_FEATURE: u32 = 0x4200_0D48;
/// FEATURE_VERIFY_PIN_DIRECT, FEATURE_GET_TLV_PROPERTIES and FEATURE_CCID_ESC_COMMAND as a
/// Windows driver offers them.
const VERIFY: u32 = 0x0031_3424;
const PROPERTIES: u32 = 0x0031_3428;
const ESCAPE: u32 = 0x0031_342C;
#[rustfmt::skip]
const FEATURES: &[u8] = &[
    0x06, 4, 0x00, 0x31, 0x34, 0x24,
    0x12, 4, 0x00, 0x31, 0x34, 0x28,
    0x13, 4, 0x00, 0x31, 0x34, 0x2C,
];
/// The same reader under pcsc-lite: CCID driver codes (`SCARD_CTL_CODE(0x330000 + tag)`) and
/// FEATURE_IFD_PIN_PROPERTIES at `SCARD_CTL_CODE(0xC00)`.
const LITE_VERIFY: u32 = 0x4233_0006;
const LITE_PIN_PROPERTIES: u32 = 0x4200_0C00;
const LITE_ESCAPE: u32 = 0x4233_0013;
#[rustfmt::skip]
const LITE_FEATURES: &[u8] = &[
    0x06, 4, 0x42, 0x33, 0x00, 0x06,
    0x0A, 4, 0x42, 0x00, 0x0C, 0x00,
    0x13, 4, 0x42, 0x33, 0x00, 0x13,
];
/// A code the reader carries out but does not offer (a vendor command).
const VENDOR_COMMAND: u32 = 0x0031_3600;
const READER_CODES: &[u32] = &[
    VERIFY,
    PROPERTIES,
    ESCAPE,
    VENDOR_COMMAND,
    LITE_VERIFY,
    LITE_PIN_PROPERTIES,
    LITE_ESCAPE,
];
const VENDOR_NAME: u32 = 0x0001_0100;
const VENDOR: &[u8] = b"PinPad Co";

impl HostCard for FakeCard {
    fn transaction(
        &mut self,
        body: &mut dyn FnMut(&dyn CardIo) -> CardDisposition,
    ) -> ScardResult<()> {
        self.note("begin");
        let disposition = body(&*self);
        self.note(&format!("end {disposition:?}"));
        Ok(())
    }

    fn disconnect(self: Box<Self>, disposition: CardDisposition) -> ScardResult<()> {
        self.note(&format!("disconnect {disposition:?}"));
        Ok(())
    }
}

/// A redirector for [`SELECTED`] and the answers it sends.
struct Harness {
    host: Arc<FakeHost>,
    redirect: SmartCardRedirect,
    replies: mpsc::UnboundedReceiver<Reply>,
    early: HashMap<u32, Answer>,
    next_completion: u32,
}

impl Harness {
    /// A harness whose fake PC/SC service numbers control codes the Windows way.
    fn new() -> Self {
        Self::with_codes(ControlCodes::Windows)
    }

    fn with_codes(codes: ControlCodes) -> Self {
        let host = Arc::new(FakeHost::default());
        let (tx, replies) = mpsc::unbounded_channel();
        let share = SmartCardShare::with_host(SELECTED, host.clone());
        Self {
            redirect: SmartCardRedirect::with_control_codes(&share, tx, codes),
            host,
            replies,
            early: HashMap::new(),
            next_completion: 1,
        }
    }

    /// Sends one call and waits for its answer (answers carry the completion id).
    async fn call(&mut self, code: ScardIoCtlCode, call: ScardCall) -> Answer {
        let completion = self.send(code, call);
        self.answer(completion).await
    }

    fn send(&mut self, code: ScardIoCtlCode, call: ScardCall) -> u32 {
        let completion = self.next_completion;
        self.next_completion += 1;
        self.redirect.call(request(code, completion), call);
        completion
    }

    /// The answer to call `completion`; answers of calls on different threads may come in any
    /// order.
    async fn answer(&mut self, completion: u32) -> Answer {
        loop {
            if let Some(answer) = self.early.remove(&completion) {
                return answer;
            }
            let (req, answer) = tokio::time::timeout(STEP, self.replies.recv())
                .await
                .expect("an answer in time")
                .expect("reply channel open");
            assert_eq!(req.header.device_id, SMARTCARD_DEVICE_ID);
            let previous = self.early.insert(req.header.completion_id, answer);
            assert!(previous.is_none(), "one answer per call");
        }
    }

    async fn establish(&mut self) -> u32 {
        let call = ScardCall::EstablishContextCall(EstablishContextCall { scope: Scope::User });
        match self.call(ScardIoCtlCode::EstablishContext, call).await {
            Answer::Context(ReturnCode::Success, context) => context,
            other => panic!("{other:?}"),
        }
    }

    async fn connect(&mut self, context: u32, reader: &str) -> Answer {
        let call = ScardCall::ConnectCall(ConnectCall {
            reader: reader.to_owned(),
            common: ConnectCommon {
                context: ScardContext::new(context),
                share_mode: SHARE_SHARED,
                preferred_protocols: CardProtocol::SCARD_PROTOCOL_TX,
            },
        });
        self.call(ScardIoCtlCode::ConnectW, call).await
    }

    async fn transmit(&mut self, context: u32, handle: u32, apdu: &[u8], room: u32) -> Answer {
        let call = ScardCall::TransmitCall(TransmitCall {
            handle: ScardHandle::new(ScardContext::new(context), handle),
            send_pci: SCardIORequest {
                protocol: CardProtocol::SCARD_PROTOCOL_T1,
                extra_bytes_length: 0,
                extra_bytes: Vec::new(),
            },
            send_length: u32::try_from(apdu.len()).expect("length"),
            send_buffer: apdu.to_vec(),
            recv_pci: None,
            recv_buffer_is_null: false,
            recv_length: room,
        });
        self.call(ScardIoCtlCode::Transmit, call).await
    }

    fn card_call(context: u32, handle: u32, disposition: u32) -> ScardCall {
        ScardCall::HCardAndDispositionCall(HCardAndDispositionCall {
            handle: ScardHandle::new(ScardContext::new(context), handle),
            disposition,
        })
    }
}

fn request(code: ScardIoCtlCode, completion: u32) -> DeviceControlRequest<ScardIoCtlCode> {
    DeviceControlRequest {
        header: DeviceIoRequest {
            device_id: SMARTCARD_DEVICE_ID,
            file_id: 0,
            completion_id: completion,
            major_function: MajorFunction::DeviceControl,
            minor_function: MinorFunction::from(0),
        },
        output_buffer_length: 2048,
        input_buffer_length: 0,
        io_control_code: code,
    }
}

fn list_readers(context: u32) -> ScardCall {
    ScardCall::ListReadersCall(ListReadersCall {
        context: ScardContext::new(context),
        groups_ptr_length: 0,
        groups_length: 0,
        groups_ptr: 0,
        groups: Vec::new(),
        readers_is_null: false,
        readers_size: u32::MAX,
    })
}

fn state(reader: &str, current: u32) -> ReaderState {
    ReaderState {
        reader: reader.to_owned(),
        common: ReaderStateCommonCall {
            current_state: CardStateFlags::from_bits_retain(current),
            event_state: CardStateFlags::empty(),
            atr_length: 0,
            atr: [0; 36],
        },
    }
}

fn status_change(context: u32, timeout: u32, states: Vec<ReaderState>) -> ScardCall {
    let count = u32::try_from(states.len()).expect("count");
    ScardCall::GetStatusChangeCall(GetStatusChangeCall {
        context: ScardContext::new(context),
        timeout,
        states_ptr_length: count,
        states_ptr: 0x0002_0000,
        states_length: count,
        states,
    })
}

fn verify(pin: &[u8]) -> Vec<u8> {
    let mut apdu = vec![
        0x00,
        0x20,
        0x00,
        0x80,
        u8::try_from(pin.len()).expect("pin"),
    ];
    apdu.extend_from_slice(pin);
    apdu
}

/// Acceptance: a card in the selected reader is found, connected, and a PIN the server
/// sends in a VERIFY APDU inside a transaction reaches it; a wrong one is refused by the card.
#[tokio::test(flavor = "multi_thread")]
async fn the_remote_pin_prompt_reaches_the_redirected_card() {
    let mut h = Harness::new();
    let context = h.establish().await;
    assert_eq!(
        h.call(ScardIoCtlCode::ListReadersW, list_readers(context))
            .await,
        Answer::Readers(ReturnCode::Success, vec![SELECTED.to_owned()])
    );
    let Answer::States(ReturnCode::Success, states) = h
        .call(
            ScardIoCtlCode::GetStatusChangeW,
            status_change(context, INFINITE, vec![state(SELECTED, 0)]),
        )
        .await
    else {
        panic!("status change");
    };
    assert!(
        states[0]
            .event_state
            .contains(CardStateFlags::SCARD_STATE_PRESENT)
    );
    assert_eq!(&states[0].atr[..ATR.len()], ATR);
    assert_eq!(states[0].atr_length, 4);

    let Answer::Connect {
        code: ReturnCode::Success,
        handle,
        protocol: PROTOCOL_T1,
        ..
    } = h.connect(context, SELECTED).await
    else {
        panic!("connect");
    };
    let begin = Harness::card_call(context, handle, 0);
    assert_eq!(
        h.call(ScardIoCtlCode::BeginTransaction, begin).await,
        Answer::Long(ReturnCode::Success)
    );
    assert_eq!(
        h.transmit(context, handle, &verify(b"000000"), 258).await,
        Answer::Transmit(ReturnCode::Success, CardData(vec![0x63, 0xC2]))
    );
    assert_eq!(
        h.transmit(context, handle, &verify(PIN), 258).await,
        Answer::Transmit(ReturnCode::Success, CardData(vec![0x90, 0x00]))
    );
    let status = ScardCall::StatusCall(StatusCall {
        handle: ScardHandle::new(ScardContext::new(context), handle),
        reader_names_is_null: false,
        reader_length: u32::MAX,
        atr_length: 32,
    });
    let Answer::Status { code, reader, .. } = h.call(ScardIoCtlCode::StatusW, status).await else {
        panic!("status");
    };
    assert_eq!((code, reader.as_str()), (ReturnCode::Success, SELECTED));
    let end = Harness::card_call(context, handle, 0);
    assert_eq!(
        h.call(ScardIoCtlCode::EndTransaction, end).await,
        Answer::Long(ReturnCode::Success)
    );
    let disconnect = Harness::card_call(context, handle, 1);
    assert_eq!(
        h.call(ScardIoCtlCode::Disconnect, disconnect).await,
        Answer::Long(ReturnCode::Success)
    );
    assert_eq!(
        h.host.log(),
        [
            format!("status change [{SELECTED:?}]"),
            format!("connect {SELECTED} Shared {}", PROTOCOL_T0 | PROTOCOL_T1),
            "begin".into(),
            "transmit".into(),
            "transmit".into(),
            "end Leave".into(),
            "disconnect Reset".into(),
        ]
    );
    // The handle is gone.
    assert_eq!(
        h.transmit(context, handle, &verify(PIN), 258).await.code(),
        ReturnCode::InvalidHandle
    );
}

/// Acceptance: with two local readers only the selected one is visible to the server.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_selected_reader_is_redirected() {
    let mut h = Harness::new();
    let context = h.establish().await;
    let Answer::Readers(_, readers) = h
        .call(ScardIoCtlCode::ListReadersA, list_readers(context))
        .await
    else {
        panic!("list");
    };
    assert_eq!(readers, [SELECTED]);
    assert_eq!(
        h.connect(context, OTHER).await.code(),
        ReturnCode::UnknownReader
    );
    let device = ScardCall::GetDeviceTypeIdCall(GetDeviceTypeIdCall {
        context: ScardContext::new(context),
        reader_ptr: 0x0002_0000,
        reader_name: OTHER.to_owned(),
    });
    assert_eq!(
        h.call(ScardIoCtlCode::GetDeviceTypeId, device).await,
        Answer::DeviceType(ReturnCode::UnknownReader)
    );

    // The other reader is reported unknown once, then nothing changes for it; the selected
    // reader is still asked for.
    let Answer::States(ReturnCode::Success, states) = h
        .call(
            ScardIoCtlCode::GetStatusChangeW,
            status_change(context, 0, vec![state(OTHER, 0), state(SELECTED, PRESENT)]),
        )
        .await
    else {
        panic!("status change");
    };
    let unknown = CardStateFlags::SCARD_STATE_UNKNOWN | CardStateFlags::SCARD_STATE_CHANGED;
    assert_eq!(states[0].event_state, unknown);
    assert_eq!(states[1].event_state.bits(), PRESENT);
    assert_eq!(
        h.call(
            ScardIoCtlCode::GetStatusChangeW,
            status_change(context, 0, vec![state(OTHER, unknown.bits())]),
        )
        .await
        .code(),
        ReturnCode::Timeout
    );
    assert!(h.host.log().iter().all(|entry| !entry.contains(OTHER)));
}

/// A status change the server waits on forever ends when the server cancels it, and contexts
/// and handles are checked on every call.
#[tokio::test(flavor = "multi_thread")]
async fn cancel_ends_a_wait_and_unknown_handles_are_refused() {
    let mut h = Harness::new();
    let context = h.establish().await;
    let waiting = h.send(
        ScardIoCtlCode::GetStatusChangeW,
        status_change(context, INFINITE, vec![state(SELECTED, PRESENT)]),
    );
    // The wait must be running before the cancel; the fake notes it first.
    tokio::time::timeout(STEP, async {
        while h.host.log().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the wait started");
    let cancel = ScardCall::ContextCall(ContextCall {
        context: ScardContext::new(context),
    });
    let cancelled = h.send(ScardIoCtlCode::Cancel, cancel);
    assert_eq!(h.answer(cancelled).await, Answer::Long(ReturnCode::Success));
    assert_eq!(h.answer(waiting).await.code(), ReturnCode::Cancelled);

    assert_eq!(
        h.call(ScardIoCtlCode::ListReadersW, list_readers(context + 100))
            .await
            .code(),
        ReturnCode::InvalidHandle
    );
    let Answer::Connect { handle, .. } = h.connect(context, SELECTED).await else {
        panic!("connect");
    };
    let other = h.establish().await;
    // A real handle named with another context is refused.
    assert_eq!(
        h.transmit(other, handle, &verify(PIN), 258).await.code(),
        ReturnCode::InvalidHandle
    );
    let release = ScardCall::ContextCall(ContextCall {
        context: ScardContext::new(context),
    });
    assert_eq!(
        h.call(ScardIoCtlCode::ReleaseContext, release.clone())
            .await,
        Answer::Long(ReturnCode::Success)
    );
    assert_eq!(
        h.call(ScardIoCtlCode::IsValidContext, release).await,
        Answer::Long(ReturnCode::InvalidHandle)
    );
    // Releasing the context ended its card.
    assert_eq!(
        h.transmit(context, handle, &verify(PIN), 258).await.code(),
        ReturnCode::InvalidHandle
    );
}

/// Server-chosen sizes are bounded: contexts, readers per wait, APDU and response lengths.
#[tokio::test(flavor = "multi_thread")]
async fn server_supplied_sizes_are_bounded() {
    let mut h = Harness::new();
    let mut contexts = Vec::new();
    for _ in 0..MAX_CONTEXTS {
        contexts.push(h.establish().await);
    }
    let call = ScardCall::EstablishContextCall(EstablishContextCall { scope: Scope::User });
    assert_eq!(
        h.call(ScardIoCtlCode::EstablishContext, call).await,
        Answer::Context(ReturnCode::NoMemory, 0)
    );
    let context = contexts[0];
    let many = (0..=MAX_READER_STATES)
        .map(|_| state(SELECTED, 0))
        .collect();
    assert_eq!(
        h.call(
            ScardIoCtlCode::GetStatusChangeW,
            status_change(context, 0, many)
        )
        .await
        .code(),
        ReturnCode::InvalidParameter
    );

    let Answer::Connect { handle, .. } = h.connect(context, SELECTED).await else {
        panic!("connect");
    };
    let long = vec![0u8; MAX_COMMAND + 1];
    assert_eq!(
        h.transmit(context, handle, &long, 258).await.code(),
        ReturnCode::InvalidParameter
    );
    // 302 response bytes do not fit the 258 the server has room for, whatever it claims
    // beyond MAX_RESPONSE is capped.
    let get_data = [0x00, 0xCB, 0x3F, 0xFF];
    assert_eq!(
        h.transmit(context, handle, &get_data, 258).await.code(),
        ReturnCode::InsufficientBuffer
    );
    let Answer::Transmit(ReturnCode::Success, data) =
        h.transmit(context, handle, &get_data, u32::MAX).await
    else {
        panic!("transmit");
    };
    assert_eq!(data.0.len(), 302);
    assert_eq!(
        format!("{data:?}"),
        "CardData(302 bytes)",
        "never the bytes"
    );

    for _ in 1..MAX_CARDS {
        assert_eq!(
            h.connect(context, SELECTED).await.code(),
            ReturnCode::Success
        );
    }
    assert_eq!(
        h.connect(context, SELECTED).await.code(),
        ReturnCode::NoMemory
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn calls_without_a_local_counterpart_are_answered_directly() {
    let mut h = Harness::new();
    assert_eq!(
        h.call(ScardIoCtlCode::Control, ScardCall::Unsupported)
            .await,
        Answer::Long(ReturnCode::UnsupportedFeature)
    );
    let direct = ScardCall::ConnectCall(ConnectCall {
        reader: SELECTED.to_owned(),
        common: ConnectCommon {
            context: ScardContext::new(h.establish().await),
            share_mode: 3,
            preferred_protocols: CardProtocol::SCARD_PROTOCOL_UNDEFINED,
        },
    });
    assert_eq!(
        h.call(ScardIoCtlCode::ConnectW, direct).await.code(),
        ReturnCode::UnsupportedFeature
    );
    assert!(h.host.log().is_empty(), "nothing reached PC/SC");
}

/// No local PC/SC service.
#[derive(Debug)]
struct NoService;

impl CardHost for NoService {
    fn establish(&self) -> ScardResult<Box<dyn HostContext>> {
        Err(ScardCode::NO_SERVICE)
    }
}

/// A server retrying `EstablishContext` without a local service is told so every time; the
/// failed contexts do not use up the context limit.
#[tokio::test(flavor = "multi_thread")]
async fn failed_contexts_do_not_use_up_the_limit() {
    let (tx, mut replies) = mpsc::unbounded_channel();
    let share = SmartCardShare::with_host(SELECTED, Arc::new(NoService));
    let mut redirect = SmartCardRedirect::new(&share, tx);
    for completion in 0..u32::try_from(MAX_CONTEXTS * 2).expect("count") {
        let call = ScardCall::EstablishContextCall(EstablishContextCall { scope: Scope::User });
        redirect.call(request(ScardIoCtlCode::EstablishContext, completion), call);
        let (_, answer) = tokio::time::timeout(STEP, replies.recv())
            .await
            .expect("an answer in time")
            .expect("reply channel open");
        assert_eq!(answer, Answer::Context(ReturnCode::NoService, 0));
    }
}

#[test]
fn local_codes_map_onto_wire_codes() {
    assert_eq!(return_code(ScardCode::CANCELLED), ReturnCode::Cancelled);
    assert_eq!(return_code(ScardCode(0x8010_0069)), ReturnCode::RemovedCard);
    assert_eq!(return_code(ScardCode(0x1234)), ReturnCode::UnknownError);
    for &code in RETURN_CODES {
        assert_eq!(return_code(ScardCode(u32::from(code))), code);
    }
}

/// `ListReadersA` gets single-byte names, `ListReadersW` UTF-16 (IronRDP's return is UTF-16
/// only).
#[test]
fn reader_lists_follow_the_character_set_of_the_call() {
    let encoded = |code| {
        let answer = Answer::Readers(ReturnCode::Success, vec!["AB".to_owned()]);
        let pdu = RdpdrPdu::DeviceControlResponse(answer.into_response(request(code, 9)));
        encode_vec(&pdu).expect("encode")
    };
    // RDPDR header (4) + device I/O response (12) + output length (4) + RPCE headers (16) +
    // return code (4) + pointer (8) + length (4), then the names.
    let names = |bytes: &[u8]| bytes[52..].to_vec();
    assert!(names(&encoded(ScardIoCtlCode::ListReadersA)).starts_with(b"AB\0\0"));
    assert!(names(&encoded(ScardIoCtlCode::ListReadersW)).starts_with(b"A\0B\0\0\0\0\0"));
}

/// Every tracing event of this test process, at every level and on every thread (card workers
/// run on threads of their own).
static CAPTURED: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Capture;

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        CAPTURED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_logs() -> bool {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    *INSTALLED.get_or_init(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .without_time()
            .with_writer(|| Capture)
            .finish();
        tracing::subscriber::set_global_default(subscriber).is_ok()
    })
}

/// Acceptance: with smart card sign-in the PIN is typed into the server's sign-in
/// screen and reaches the card as a VERIFY APDU through this redirection; neither the right
/// nor a wrong PIN appears in the log at TRACE, in any form.
#[tokio::test(flavor = "multi_thread")]
async fn the_sign_in_pin_never_reaches_the_log() {
    assert!(capture_logs(), "this test owns the global subscriber");
    std::thread::spawn(|| tracing::trace!("capture-probe"))
        .join()
        .expect("probe thread");

    let mut h = Harness::new();
    let context = h.establish().await;
    let Answer::Connect { handle, .. } = h.connect(context, SELECTED).await else {
        panic!("connect");
    };
    let begin = Harness::card_call(context, handle, 0);
    assert_eq!(
        h.call(ScardIoCtlCode::BeginTransaction, begin).await,
        Answer::Long(ReturnCode::Success)
    );
    const WRONG: &[u8] = b"987654";
    assert_eq!(
        h.transmit(context, handle, &verify(WRONG), 258).await,
        Answer::Transmit(ReturnCode::Success, CardData(vec![0x63, 0xC2]))
    );
    assert_eq!(
        h.transmit(context, handle, &verify(PIN), 258).await,
        Answer::Transmit(ReturnCode::Success, CardData(vec![0x90, 0x00]))
    );
    let end = Harness::card_call(context, handle, 0);
    h.call(ScardIoCtlCode::EndTransaction, end).await;

    let log = String::from_utf8_lossy(
        &CAPTURED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
    .into_owned();
    assert!(
        log.contains("capture-probe"),
        "the capture sees other threads"
    );
    for pin in [PIN, WRONG] {
        let decimal = pin.iter().map(u8::to_string).collect::<Vec<_>>();
        let hex = pin.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>();
        let hex_upper = pin.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>();
        let forms = [
            String::from_utf8_lossy(pin).into_owned(),
            decimal.join(", "),
            hex.join(""),
            hex.join(" "),
            hex_upper.join(""),
            hex_upper.join(" "),
        ];
        for form in forms {
            assert!(!log.contains(&form), "the PIN ({form}) leaked:\n{log}");
        }
    }
}

/// The sign-in flag belongs to the share it was set on and shows in `Debug`.
#[test]
fn sign_in_without_nla_is_set_on_one_share_only() {
    let host: Arc<dyn CardHost> = Arc::new(NoService);
    let plain = SmartCardShare::with_host(SELECTED, host.clone());
    let signing_in = plain.clone().sign_in_without_nla();
    assert!(!plain.signs_in_without_nla());
    assert!(signing_in.signs_in_without_nla());
    assert_ne!(plain, signing_in);
    assert_eq!(signing_in.reader(), SELECTED);
    assert!(format!("{signing_in:?}").contains("sign_in_without_nla: true"));
}

fn card_id(card: u8) -> Vec<u8> {
    vec![card; 16]
}

fn read_call(context: u32, card: u8, name: &str, freshness: u32) -> ReadCacheCall {
    ReadCacheCall {
        lookup_name: name.to_owned(),
        common: ReadCacheCommon {
            context: ScardContext::new(context),
            card_uuid: card_id(card),
            freshness_counter: freshness,
            data_is_null: false,
            data_len: 4096,
        },
    }
}

impl Harness {
    async fn write_cache(
        &mut self,
        context: u32,
        card: u8,
        name: &str,
        freshness: u32,
        data: &[u8],
    ) -> ReturnCode {
        let call = ScardCall::WriteCacheCall(WriteCacheCall {
            lookup_name: name.to_owned(),
            common: WriteCacheCommon {
                context: ScardContext::new(context),
                card_uuid: card_id(card),
                freshness_counter: freshness,
                data: data.to_vec(),
            },
        });
        self.call(ScardIoCtlCode::WriteCacheW, call).await.code()
    }

    async fn read_cache(&mut self, context: u32, card: u8, name: &str, freshness: u32) -> Answer {
        let call = ScardCall::ReadCacheCall(read_call(context, card, name, freshness));
        self.call(ScardIoCtlCode::ReadCacheW, call).await
    }

    /// The data cached under `name` for `card`, whatever its freshness.
    async fn cached(&mut self, context: u32, card: u8, name: &str) -> Option<Vec<u8>> {
        match self.read_cache(context, card, name, 0).await {
            Answer::Cache(ReturnCode::Success, data) => Some(data.0),
            Answer::Cache(ReturnCode::CacheItemNotFound, data) => {
                assert!(data.0.is_empty());
                None
            }
            other => panic!("{other:?}"),
        }
    }
}

const OK: ReturnCode = ReturnCode::Success;

/// A cache item is read back while it is at least as fresh as the caller asks, and not
/// otherwise; unknown names and contexts do not hit.
#[tokio::test(flavor = "multi_thread")]
async fn cache_items_are_read_back_when_fresh_enough() {
    let mut h = Harness::new();
    let context = h.establish().await;
    assert_eq!(h.cached(context, 1, "cert").await, None);
    assert_eq!(h.write_cache(context, 1, "cert", 5, b"container").await, OK);
    assert_eq!(
        h.read_cache(context, 1, "cert", 5).await,
        Answer::Cache(OK, CardData(b"container".to_vec()))
    );
    assert_eq!(
        h.cached(context, 1, "cert").await,
        Some(b"container".to_vec())
    );
    assert_eq!(
        h.read_cache(context, 1, "cert", 6).await.code(),
        ReturnCode::CacheItemNotFound
    );
    assert_eq!(h.cached(context, 1, "other").await, None);
    assert_eq!(
        h.read_cache(99, 1, "cert", 0).await.code(),
        ReturnCode::InvalidHandle
    );
    assert_eq!(
        h.write_cache(99, 1, "cert", 9, b"x").await,
        ReturnCode::InvalidHandle
    );
    assert_eq!(
        h.cached(context, 1, "cert").await,
        Some(b"container".to_vec())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_write_does_not_replace_a_fresher_item() {
    let mut h = Harness::new();
    let context = h.establish().await;
    h.write_cache(context, 1, "cert", 5, b"new").await;
    assert_eq!(h.write_cache(context, 1, "cert", 4, b"old").await, OK);
    assert_eq!(h.cached(context, 1, "cert").await, Some(b"new".to_vec()));
    h.write_cache(context, 1, "cert", 5, b"same").await;
    assert_eq!(h.cached(context, 1, "cert").await, Some(b"same".to_vec()));
    h.write_cache(context, 1, "cert", 6, b"newer").await;
    assert_eq!(h.cached(context, 1, "cert").await, Some(b"newer".to_vec()));
}

#[tokio::test(flavor = "multi_thread")]
async fn cards_with_the_same_lookup_name_do_not_share_items() {
    let mut h = Harness::new();
    let context = h.establish().await;
    h.write_cache(context, 1, "cert", 1, b"first").await;
    assert_eq!(h.cached(context, 2, "cert").await, None);
    h.write_cache(context, 2, "cert", 1, b"second").await;
    assert_eq!(h.cached(context, 1, "cert").await, Some(b"first".to_vec()));
    assert_eq!(h.cached(context, 2, "cert").await, Some(b"second".to_vec()));
}

#[tokio::test(flavor = "multi_thread")]
async fn oversize_cache_items_are_refused() {
    let mut h = Harness::new();
    let context = h.establish().await;
    // The lookup name counts toward the size.
    let fits = vec![7; MAX_CACHE_ITEM - 1];
    assert_eq!(h.write_cache(context, 1, "a", 1, &fits).await, OK);
    let big = vec![7; MAX_CACHE_ITEM];
    assert_eq!(
        h.write_cache(context, 1, "b", 1, &big).await,
        ReturnCode::CacheItemTooBig
    );
    assert_eq!(h.cached(context, 1, "b").await, None);
    assert_eq!(h.cached(context, 1, "a").await, Some(fits));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_oldest_item_is_evicted_past_the_item_limit() {
    let mut h = Harness::new();
    let context = h.establish().await;
    for index in 0..=MAX_CACHE_ITEMS {
        let name = format!("item {index}");
        assert_eq!(h.write_cache(context, 1, &name, 1, b"x").await, OK);
    }
    assert_eq!(h.cached(context, 1, "item 0").await, None);
    assert_eq!(h.cached(context, 1, "item 1").await, Some(b"x".to_vec()));
    let last = format!("item {MAX_CACHE_ITEMS}");
    assert_eq!(h.cached(context, 1, &last).await, Some(b"x".to_vec()));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_oldest_items_are_evicted_past_the_byte_limit() {
    let mut h = Harness::new();
    let context = h.establish().await;
    // Each item (one-byte name and the rest data) takes exactly the item limit.
    let data = vec![1; MAX_CACHE_ITEM - 1];
    let items = MAX_CACHE_BYTES / MAX_CACHE_ITEM;
    let name = |index: usize| char::from(b'a' + u8::try_from(index).expect("index")).to_string();
    for index in 0..=items {
        assert_eq!(h.write_cache(context, 1, &name(index), 1, &data).await, OK);
    }
    assert_eq!(h.cached(context, 1, &name(0)).await, None);
    assert_eq!(h.cached(context, 1, &name(1)).await, Some(data.clone()));
    assert_eq!(h.cached(context, 1, &name(items)).await, Some(data));
}

/// A card that is reset on disconnect, unpowered at the end of a transaction or taken out of
/// the reader loses its items; one that is left as it was keeps them.
#[tokio::test(flavor = "multi_thread")]
async fn cache_items_go_with_a_reset_or_removed_card() {
    let mut h = Harness::new();
    let context = h.establish().await;
    let container = Some(b"container".to_vec());
    h.write_cache(context, 1, "cert", 1, b"container").await;

    let Answer::Connect { handle, .. } = h.connect(context, SELECTED).await else {
        panic!("connect");
    };
    let leave = Harness::card_call(context, handle, 0);
    assert_eq!(
        h.call(ScardIoCtlCode::Disconnect, leave).await,
        Answer::Long(OK)
    );
    assert_eq!(h.cached(context, 1, "cert").await, container);

    let Answer::Connect { handle, .. } = h.connect(context, SELECTED).await else {
        panic!("connect");
    };
    let reset = Harness::card_call(context, handle, 1);
    assert_eq!(
        h.call(ScardIoCtlCode::Disconnect, reset).await,
        Answer::Long(OK)
    );
    assert_eq!(h.cached(context, 1, "cert").await, None);

    h.write_cache(context, 1, "cert", 1, b"container").await;
    let Answer::Connect { handle, .. } = h.connect(context, SELECTED).await else {
        panic!("connect");
    };
    let begin = Harness::card_call(context, handle, 0);
    h.call(ScardIoCtlCode::BeginTransaction, begin).await;
    let unpower = Harness::card_call(context, handle, 2);
    assert_eq!(
        h.call(ScardIoCtlCode::EndTransaction, unpower).await,
        Answer::Long(OK)
    );
    assert_eq!(h.cached(context, 1, "cert").await, None);

    h.write_cache(context, 1, "cert", 1, b"container").await;
    h.host.removed.store(true, Ordering::SeqCst);
    let Answer::States(ReturnCode::Success, states) = h
        .call(
            ScardIoCtlCode::GetStatusChangeW,
            status_change(context, INFINITE, vec![state(SELECTED, PRESENT)]),
        )
        .await
    else {
        panic!("status change");
    };
    assert!(
        states[0]
            .event_state
            .contains(CardStateFlags::SCARD_STATE_EMPTY)
    );
    assert_eq!(h.cached(context, 1, "cert").await, None);
}

/// The cache belongs to the session: it is empty once the redirection is gone.
#[tokio::test(flavor = "multi_thread")]
async fn the_cache_is_cleared_with_the_session() {
    let mut h = Harness::new();
    let context = h.establish().await;
    h.write_cache(context, 1, "cert", 1, b"container").await;
    let cache = h.redirect.cache.clone();
    assert_eq!(cache.read(&read_call(context, 1, "cert", 0)).code(), OK);
    drop(h.redirect);
    assert_eq!(
        cache.read(&read_call(context, 1, "cert", 0)).code(),
        ReturnCode::CacheItemNotFound
    );
}

impl Harness {
    async fn connected(&mut self) -> (u32, u32) {
        let context = self.establish().await;
        let Answer::Connect {
            code: ReturnCode::Success,
            handle,
            ..
        } = self.connect(context, SELECTED).await
        else {
            panic!("connect");
        };
        (context, handle)
    }

    async fn control(&mut self, card: (u32, u32), code: u32, input: &[u8], room: u32) -> Answer {
        let call = ScardCall::ControlCall(ControlCall {
            handle: ScardHandle::new(ScardContext::new(card.0), card.1),
            control_code: code,
            in_buffer: input.to_vec(),
            out_buffer_is_null: false,
            out_buffer_size: room,
        });
        self.call(ScardIoCtlCode::Control, call).await
    }

    async fn attrib(&mut self, card: (u32, u32), id: u32, is_null: bool, room: u32) -> Answer {
        let call = ScardCall::GetAttribCall(GetAttribCall {
            handle: ScardHandle::new(ScardContext::new(card.0), card.1),
            attr_id: id,
            attr_is_null: is_null,
            attr_length: room,
        });
        self.call(ScardIoCtlCode::GetAttrib, call).await
    }
}

impl FakeHost {
    /// How many control calls with `code` reached the reader.
    fn controls(&self, code: u32) -> usize {
        let entry = format!("control {code:#x}");
        self.log().iter().filter(|seen| **seen == entry).count()
    }
}

fn echoed(data: &[u8]) -> Answer {
    Answer::Control(ReturnCode::Success, CardData(data.to_vec()))
}

fn refused() -> Answer {
    Answer::Control(ReturnCode::UnsupportedFeature, CardData(Vec::new()))
}

#[tokio::test(flavor = "multi_thread")]
async fn the_feature_request_and_offered_pin_features_reach_the_reader() {
    let mut h = Harness::new();
    let card = h.connected().await;
    // The reader's list less the CCID escape.
    assert_eq!(
        h.control(card, GET_FEATURE, &[], 1024).await,
        echoed(&FEATURES[..12])
    );
    assert_eq!(
        h.control(card, GET_FEATURE, &[], 1024).await,
        echoed(&FEATURES[..12])
    );
    assert_eq!(
        h.host.controls(GET_FEATURE),
        1,
        "the list is read once per handle"
    );
    assert_eq!(
        h.control(card, VERIFY, b"verify", 1024).await,
        echoed(b"verify")
    );
    assert_eq!(h.host.controls(VERIFY), 1);
}

/// The payload of a PIN pad control call (the verify structure may hold a PIN) never reaches
/// the log, at TRACE, in any form.
#[tokio::test(flavor = "multi_thread")]
async fn a_pin_pad_control_payload_never_reaches_the_log() {
    assert!(capture_logs(), "this test owns the global subscriber");
    const PAYLOAD: &[u8] = b"pad-secret-471100";
    let mut h = Harness::new();
    let card = h.connected().await;
    h.control(card, GET_FEATURE, &[], 1024).await;
    assert_eq!(
        h.control(card, VERIFY, PAYLOAD, 1024).await,
        echoed(PAYLOAD)
    );
    h.control(card, VENDOR_COMMAND, PAYLOAD, 64).await;

    let log = String::from_utf8_lossy(
        &CAPTURED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
    .into_owned();
    let hex = PAYLOAD
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>();
    for form in [
        String::from_utf8_lossy(PAYLOAD).into_owned(),
        PAYLOAD
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        hex.join(""),
        hex.join(" "),
    ] {
        assert!(!log.contains(&form), "the payload ({form}) leaked:\n{log}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn codes_the_reader_does_not_offer_for_pin_entry_never_reach_it() {
    let mut h = Harness::new();
    let card = h.connected().await;
    // Before and after the server has asked for the features.
    assert_eq!(h.control(card, VENDOR_COMMAND, b"x", 64).await, refused());
    h.control(card, GET_FEATURE, &[], 1024).await;
    for code in [VENDOR_COMMAND, ESCAPE, LITE_VERIFY, 0] {
        assert_eq!(h.control(card, code, b"x", 64).await, refused());
    }
    for code in [VENDOR_COMMAND, ESCAPE, LITE_VERIFY, 0] {
        assert_eq!(h.host.controls(code), 0, "{code:#x} reached the reader");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_feature_learnt_on_an_earlier_handle_works_on_a_new_one() {
    let mut h = Harness::new();
    let first = h.connected().await;
    h.control(first, GET_FEATURE, &[], 1024).await;
    let second = h.connected().await;
    assert_eq!(h.control(second, VERIFY, b"pin", 64).await, echoed(b"pin"));
    assert_eq!(h.host.controls(GET_FEATURE), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn pcsc_lite_codes_are_translated_both_ways() {
    let mut h = Harness::with_codes(ControlCodes::PcscLite);
    let card = h.connected().await;
    // VERIFY_PIN_DIRECT has no Windows form and becomes SCARD_CTL_CODE(3406); the PIN
    // properties at SCARD_CTL_CODE(0xC00) keep their function number.
    let verify = 0x0031_3538;
    let properties = 0x0031_3000;
    #[rustfmt::skip]
    let expected = [
        0x06, 4, 0x00, 0x31, 0x35, 0x38,
        0x0A, 4, 0x00, 0x31, 0x30, 0x00,
    ];
    assert_eq!(
        h.control(card, GET_FEATURE, &[], 1024).await,
        echoed(&expected)
    );
    assert_eq!(h.host.controls(LITE_GET_FEATURE), 1);
    assert_eq!(h.host.controls(GET_FEATURE), 0);
    assert_eq!(h.control(card, verify, b"pin", 64).await, echoed(b"pin"));
    assert_eq!(h.control(card, properties, &[], 64).await, echoed(&[]));
    assert_eq!(h.host.controls(LITE_VERIFY), 1);
    assert_eq!(h.host.controls(LITE_PIN_PROPERTIES), 1);
    // The reader's own codes, and the escape under the code it would get, are refused.
    for code in [LITE_VERIFY, LITE_ESCAPE, 0x0031_356C] {
        assert_eq!(h.control(card, code, b"x", 64).await, refused());
    }
    assert_eq!(h.host.controls(LITE_ESCAPE), 0);
}

#[test]
fn feature_lists_are_filtered_and_translated() {
    use super::control::{Feature, pin_features, server_tlv};

    assert_eq!(ControlCodes::Windows.ctl_code(3400), GET_FEATURE);
    assert_eq!(ControlCodes::PcscLite.ctl_code(3400), LITE_GET_FEATURE);
    #[rustfmt::skip]
    let tlv = [
        0x06, 2, 0xAA, 0xBB,             // wrong length: skipped
        0x07, 4, 0x42, 0x00, 0x00, 0x10, // MODIFY_PIN_DIRECT at SCARD_CTL_CODE(0x10)
        0x07, 4, 0x42, 0x00, 0x00, 0x11, // the same tag again
        0x0B, 4, 0x42, 0x00, 0x0D, 0x48, // ABORT under the feature request's own code
        0x09, 4, 0x42, 0x33, 0x00, 0x09, // MCT_UNIVERSAL: not a PIN feature
        0x12, 4, 0x42, 0x33,             // truncated
    ];
    let features = pin_features(ControlCodes::PcscLite, &tlv);
    assert_eq!(
        features,
        [Feature {
            tag: 0x07,
            local: 0x4200_0010,
            server: 0x0031_0040,
        }]
    );
    // Back through a Windows host the list reads the same.
    let seen = pin_features(ControlCodes::Windows, &server_tlv(&features));
    assert_eq!(seen[0].server, features[0].server);
    assert_eq!(seen[0].local, features[0].server);
}

#[tokio::test(flavor = "multi_thread")]
async fn reader_control_works_inside_a_transaction_and_maps_errors() {
    let mut h = Harness::new();
    let card = h.connected().await;
    let begin = Harness::card_call(card.0, card.1, 0);
    h.call(ScardIoCtlCode::BeginTransaction, begin).await;
    assert_eq!(
        h.control(card, GET_FEATURE, &[], 1024).await.code(),
        ReturnCode::Success
    );
    // The reply does not fit the server's buffer.
    assert_eq!(
        h.control(card, GET_FEATURE, &[], 2).await,
        Answer::Control(ReturnCode::InsufficientBuffer, CardData(Vec::new()))
    );
    assert_eq!(
        h.control(card, 0x0031_9999, &[], 16).await,
        Answer::Control(ReturnCode::UnsupportedFeature, CardData(Vec::new()))
    );
    let end = Harness::card_call(card.0, card.1, 0);
    assert_eq!(
        h.call(ScardIoCtlCode::EndTransaction, end).await,
        Answer::Long(ReturnCode::Success)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reader_control_needs_a_handle_of_this_session() {
    let mut h = Harness::new();
    let (context, handle) = h.connected().await;
    for card in [(context, handle + 7), (context + 7, handle)] {
        assert_eq!(
            h.control(card, GET_FEATURE, &[], 16).await,
            Answer::Control(ReturnCode::InvalidHandle, CardData(Vec::new()))
        );
    }
    let oversize = vec![0u8; MAX_CONTROL + 1];
    assert_eq!(
        h.control((context, handle), VERIFY, &oversize, 16)
            .await
            .code(),
        ReturnCode::InvalidParameter
    );
    assert!(
        !h.host
            .log()
            .iter()
            .any(|entry| entry.starts_with("control"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn attributes_are_read_with_the_size_rules_of_scard_get_attrib() {
    let mut h = Harness::new();
    let card = h.connected().await;
    let ok = |data: &[u8]| Answer::Attrib {
        code: ReturnCode::Success,
        data: CardData(data.to_vec()),
        size: None,
    };
    assert_eq!(h.attrib(card, VENDOR_NAME, false, 64).await, ok(VENDOR));
    let size = u32::try_from(VENDOR.len()).expect("length");
    // No buffer: only the length.
    assert_eq!(
        h.attrib(card, VENDOR_NAME, true, 0).await,
        Answer::Attrib {
            code: ReturnCode::Success,
            data: CardData(Vec::new()),
            size: Some(size),
        }
    );
    // A buffer that is too small.
    assert_eq!(
        h.attrib(card, VENDOR_NAME, false, 3).await,
        Answer::Attrib {
            code: ReturnCode::InsufficientBuffer,
            data: CardData(Vec::new()),
            size: Some(size),
        }
    );
    assert_eq!(
        h.attrib(card, 0x0001_0101, false, 64).await.code(),
        ReturnCode::UnsupportedFeature
    );
    assert_eq!(
        h.attrib((card.0, card.1 + 7), VENDOR_NAME, false, 64)
            .await
            .code(),
        ReturnCode::InvalidHandle
    );
}

#[test]
fn control_and_attribute_replies_encode() {
    let encoded = |answer: Answer, code| {
        let pdu = RdpdrPdu::DeviceControlResponse(answer.into_response(request(code, 9)));
        encode_vec(&pdu).expect("encode")
    };
    let control = encoded(
        Answer::Control(ReturnCode::Success, CardData(vec![1, 2, 3])),
        ScardIoCtlCode::Control,
    );
    assert!(control.windows(3).any(|w| w == [1, 2, 3]));
    let probe = encoded(
        Answer::Attrib {
            code: ReturnCode::Success,
            data: CardData(Vec::new()),
            size: Some(9),
        },
        ScardIoCtlCode::GetAttrib,
    );
    let full = encoded(
        Answer::Attrib {
            code: ReturnCode::Success,
            data: CardData(vec![7; 9]),
            size: None,
        },
        ScardIoCtlCode::GetAttrib,
    );
    assert!(full.len() > probe.len());
}
