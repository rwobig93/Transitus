//! The WebAuthn pipeline over a fake backend, prompter and site filter, driven the way the
//! session drives it: requests through channel instances (or a DRDYNVC client), later answers
//! through [`WebAuthnHub::next`].

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironrdp_core::{Decode as _, ReadCursor, encode_vec};
use ironrdp_dvc::pdu::{
    CreateRequestPdu, CreationStatus, DataPdu, DrdynvcClientPdu, DrdynvcDataPdu, DrdynvcServerPdu,
};
use ironrdp_rdpewa::pdu::{
    CborKey, CborValue, DeviceInfo, RdpewaRequest, RpcCommand, WebAuthnPara, decode_all,
    encode_to_vec,
};
use ironrdp_svc::SvcProcessor as _;
use sha2::{Digest as _, Sha256};

use super::*;
use crate::channels::ChannelConfig;

pub(super) const RP_ID: &str = "login.example.com";
const ORIGIN: &str = "https://login.example.com";
const REMOTE_HOST: &str = "desk.corp.example";
const USER_NAME: &str = "alice.fixture@example.com";
const USER_ID: &[u8] = b"user-handle-0042";
const CHALLENGE: &str = "Y2hhbGxlbmdlLWZpeHR1cmUtNDI";
const CREDENTIAL_ID: [u8; 16] = [
    0xc7, 0x1d, 0x3e, 0x90, 0x5b, 0xa2, 0x44, 0x0f, 0x8e, 0x61, 0xd9, 0x27, 0x13, 0xbe, 0x7a, 0x04,
];
pub(super) const CANCELLATION_ID: [u8; 16] = [
    0x5a, 0x0c, 0x77, 0x31, 0xe2, 0x4b, 0x9d, 0x08, 0x6f, 0x15, 0xa3, 0xc4, 0x2e, 0x91, 0xb0, 0x6d,
];
const TRANSACTION_ID: [u8; 16] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
];

pub(super) fn client_data(kind: &str, origin: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{CHALLENGE}","origin":"{origin}","crossOrigin":false}}"#
    )
    .into_bytes()
}

pub(super) fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

fn text(value: &str) -> CborValue {
    CborValue::Text(value.to_owned())
}

fn text_map(entries: &[(&str, CborValue)]) -> CborValue {
    CborValue::Map(
        entries
            .iter()
            .map(|(key, value)| (CborKey::text(*key), value.clone()))
            .collect(),
    )
}

fn descriptor() -> CborValue {
    CborValue::Array(vec![text_map(&[
        ("type", text("public-key")),
        ("id", CborValue::Bytes(CREDENTIAL_ID.to_vec())),
    ])])
}

/// One WEB_AUTHN request, valid unless a test changes a field.
#[derive(Clone)]
pub(super) struct Ceremony {
    pub(super) kind: OperationKind,
    pub(super) subcommand: u8,
    pub(super) ctap_rp_id: String,
    pub(super) outer_rp_id: Option<String>,
    pub(super) client_data_json: Option<Vec<u8>>,
    pub(super) hash: Vec<u8>,
    pub(super) flags: u32,
    pub(super) timeout_ms: u32,
    pub(super) cancellation_id: Option<Vec<u8>>,
    pub(super) extra: Vec<(i64, CborValue)>,
}

impl Ceremony {
    pub(super) fn new(kind: OperationKind) -> Self {
        let json = client_data(
            match kind {
                OperationKind::MakeCredential => "webauthn.create",
                OperationKind::GetAssertion => "webauthn.get",
            },
            ORIGIN,
        );
        Self {
            kind,
            subcommand: kind.subcommand(),
            ctap_rp_id: RP_ID.to_owned(),
            outer_rp_id: Some(RP_ID.to_owned()),
            hash: sha256(&json),
            client_data_json: Some(json),
            flags: 0,
            timeout_ms: 60_000,
            cancellation_id: Some(CANCELLATION_ID.to_vec()),
            extra: Vec::new(),
        }
    }

    pub(super) fn get_assertion() -> Self {
        Self::new(OperationKind::GetAssertion)
    }

    pub(super) fn make_credential() -> Self {
        Self::new(OperationKind::MakeCredential)
    }

    /// A hash-only request (older hosts): no clientDataJSON.
    pub(super) fn hash_only(mut self) -> Self {
        self.client_data_json = None;
        self
    }

    fn with_client_data(mut self, json: Vec<u8>) -> Self {
        self.hash = sha256(&json);
        self.client_data_json = Some(json);
        self
    }

    fn ctap_map(&self) -> CborValue {
        let mut map = BTreeMap::new();
        let hash = CborValue::Bytes(self.hash.clone());
        match self.kind {
            OperationKind::MakeCredential => {
                map.insert(CborKey::Int(1), hash);
                map.insert(
                    CborKey::Int(2),
                    text_map(&[("id", text(&self.ctap_rp_id)), ("name", text("Example"))]),
                );
                map.insert(
                    CborKey::Int(3),
                    text_map(&[
                        ("id", CborValue::Bytes(USER_ID.to_vec())),
                        ("name", text(USER_NAME)),
                        ("displayName", text("Alice Fixture")),
                    ]),
                );
                map.insert(
                    CborKey::Int(4),
                    CborValue::Array(vec![text_map(&[
                        ("alg", CborValue::Negative(-7)),
                        ("type", text("public-key")),
                    ])]),
                );
                map.insert(CborKey::Int(5), descriptor());
                map.insert(CborKey::Int(7), text_map(&[("rk", CborValue::Bool(true))]));
            }
            OperationKind::GetAssertion => {
                map.insert(CborKey::Int(1), text(&self.ctap_rp_id));
                map.insert(CborKey::Int(2), hash);
                map.insert(CborKey::Int(3), descriptor());
                map.insert(CborKey::Int(5), text_map(&[("up", CborValue::Bool(true))]));
            }
        }
        for (key, value) in &self.extra {
            map.insert(CborKey::Int(*key), value.clone());
        }
        CborValue::Map(map)
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut body = vec![self.subcommand];
        body.extend(encode_to_vec(&self.ctap_map()).expect("CTAP map"));
        RdpewaRequest {
            command: RpcCommand::WebAuthn,
            flags: self.flags,
            rp_id: self.outer_rp_id.clone(),
            timeout_ms: self.timeout_ms,
            transaction_id: TRANSACTION_ID.to_vec(),
            client_data_json: self.client_data_json.clone(),
            webauthn_para: Some(WebAuthnPara {
                cancellation_id: self.cancellation_id.clone(),
                ..WebAuthnPara::default()
            }),
            request_body: body,
            raw: BTreeMap::new(),
        }
        .encode()
        .expect("request")
    }
}

/// A request of another command.
pub(super) fn command(
    command: RpcCommand,
    para: Option<WebAuthnPara>,
    rp_id: Option<&str>,
) -> Vec<u8> {
    RdpewaRequest {
        command,
        flags: 0,
        rp_id: rp_id.map(str::to_owned),
        timeout_ms: 0,
        transaction_id: TRANSACTION_ID.to_vec(),
        client_data_json: None,
        webauthn_para: para,
        request_body: Vec::new(),
        raw: BTreeMap::new(),
    }
    .encode()
    .expect("request")
}

pub(super) fn cancel(cancellation_id: &[u8]) -> Vec<u8> {
    cancel_with(cancellation_id, Some(cancellation_id))
}

/// A CANCEL_CUR_OP carrying the id in the request body and/or the para copy.
pub(super) fn cancel_with(body: &[u8], para: Option<&[u8]>) -> Vec<u8> {
    RdpewaRequest {
        command: RpcCommand::CancelCurOp,
        flags: 0,
        rp_id: None,
        timeout_ms: 0,
        transaction_id: TRANSACTION_ID.to_vec(),
        client_data_json: None,
        webauthn_para: para.map(|id| WebAuthnPara {
            cancellation_id: Some(id.to_vec()),
            ..WebAuthnPara::default()
        }),
        request_body: body.to_vec(),
        raw: BTreeMap::new(),
    }
    .encode()
    .expect("request")
}

/// The authenticator's answer the fake backend sends.
pub(super) fn assertion_payload() -> WebAuthnResponsePayload {
    WebAuthnResponsePayload {
        device_info: DeviceInfo::default(),
        status: 0,
        response: vec![0x00, 0xa1, 0x01, 0x02],
    }
}

/// Records every call; answers a ceremony at once unless told to hold it.
#[derive(Default)]
pub(super) struct FakeBackend {
    pub(super) hold: bool,
    pub(super) raw_path: bool,
    pub(super) begun: Mutex<Vec<GuardedOperation>>,
    held: Mutex<Vec<Reply>>,
    cancelled: Mutex<Vec<OperationId>>,
    raw: Mutex<Vec<Vec<u8>>>,
}

impl FakeBackend {
    fn holding() -> Self {
        Self {
            hold: true,
            ..Self::default()
        }
    }

    pub(super) fn calls(&self) -> usize {
        self.begun.lock().expect("begun").len()
    }

    fn cancelled(&self) -> Vec<OperationId> {
        self.cancelled.lock().expect("cancelled").clone()
    }

    fn release(&self) -> Reply {
        self.held.lock().expect("held").remove(0)
    }
}

impl WebAuthnBackend for FakeBackend {
    fn api_version(&self) -> Result<u32, Hresult> {
        Ok(4)
    }

    fn is_uvpaa(&self) -> Result<bool, Hresult> {
        Ok(false)
    }

    fn begin(&self, operation: GuardedOperation, reply: Reply) -> Result<(), Hresult> {
        self.begun.lock().expect("begun").push(operation);
        if self.hold {
            self.held.lock().expect("held").push(reply);
        } else {
            reply.webauthn(&assertion_payload());
        }
        Ok(())
    }

    fn cancel(&self, operation: OperationId) {
        self.cancelled.lock().expect("cancelled").push(operation);
    }

    fn forward_raw(&self, request: &[u8], reply: Reply) -> Result<(), Hresult> {
        if !self.raw_path {
            return Err(Hresult::E_NOTIMPL);
        }
        self.raw.lock().expect("raw").push(request.to_vec());
        reply.raw(vec![0, 0, 0, 0, 0xa0]);
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) enum Answer {
    Allow,
    Deny,
    Never,
}

/// Sets its flag when the question's future is dropped (the question is dismissed).
struct Dismissed(Arc<AtomicBool>);

impl Drop for Dismissed {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

pub(super) struct FakePrompter {
    answer: Answer,
    asked: Mutex<Vec<AllowRequest>>,
    dismissed: Arc<AtomicBool>,
    /// The PIN answers, in order; none left answers `None`.
    pins: Mutex<std::collections::VecDeque<Option<String>>>,
    /// Every PIN question: the rpId and the retries shown.
    pub(super) pin_asked: Mutex<Vec<(String, u32)>>,
    pub(super) pin_purposes: Mutex<Vec<PinPurpose>>,
    pub(super) touched: Mutex<Vec<(String, OperationKind)>>,
    /// The handle each touch notice carried.
    pub(super) cancels: Mutex<Vec<CeremonyCancel>>,
    pub(super) done: std::sync::atomic::AtomicUsize,
}

impl FakePrompter {
    pub(super) fn new(answer: Answer) -> Self {
        Self {
            answer,
            asked: Mutex::new(Vec::new()),
            dismissed: Arc::new(AtomicBool::new(false)),
            pins: Mutex::default(),
            pin_asked: Mutex::default(),
            pin_purposes: Mutex::default(),
            touched: Mutex::default(),
            cancels: Mutex::default(),
            done: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Answers the PIN questions with `pins`, in order.
    pub(super) fn with_pins(self, pins: &[Option<&str>]) -> Self {
        *self.pins.lock().expect("pins") = pins.iter().map(|pin| pin.map(str::to_owned)).collect();
        self
    }

    pub(super) fn asked(&self) -> Vec<AllowRequest> {
        self.asked.lock().expect("asked").clone()
    }

    fn dismissed(&self) -> bool {
        self.dismissed.load(Ordering::SeqCst)
    }
}

impl WebAuthnPrompter for FakePrompter {
    fn allow(&self, request: AllowRequest) -> BoxFuture<'static, bool> {
        self.asked.lock().expect("asked").push(request);
        match self.answer {
            Answer::Allow => Box::pin(async { true }),
            Answer::Deny => Box::pin(async { false }),
            Answer::Never => {
                let dismissed = Dismissed(self.dismissed.clone());
                Box::pin(async move {
                    let _dismissed = dismissed;
                    std::future::pending().await
                })
            }
        }
    }

    fn touch(&self, rp_id: &str, kind: OperationKind, _: Instant, cancel: &CeremonyCancel) {
        self.touched
            .lock()
            .expect("touched")
            .push((rp_id.to_owned(), kind));
        self.cancels.lock().expect("cancels").push(cancel.clone());
    }

    fn pin(
        &self,
        rp_id: &str,
        retries: u32,
        purpose: PinPurpose,
    ) -> BoxFuture<'static, Option<Secret<String>>> {
        self.pin_purposes
            .lock()
            .expect("pin purposes")
            .push(purpose);
        self.pin_asked
            .lock()
            .expect("pin asked")
            .push((rp_id.to_owned(), retries));
        let pin = self.pins.lock().expect("pins").pop_front().flatten();
        Box::pin(async move { pin.map(Secret::new) })
    }

    fn done(&self) {
        self.done.fetch_add(1, Ordering::SeqCst);
    }
}

pub(super) struct FakeSites {
    allow: bool,
    restricting: bool,
    asked: Mutex<Vec<String>>,
}

impl FakeSites {
    pub(super) fn new(allow: bool) -> Self {
        Self {
            allow,
            restricting: !allow,
            asked: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn asked(&self) -> Vec<String> {
        self.asked.lock().expect("asked").clone()
    }
}

impl SiteFilter for FakeSites {
    fn allows(&self, rp_id: &str) -> bool {
        self.asked.lock().expect("asked").push(rp_id.to_owned());
        self.allow
    }

    fn is_restricting(&self) -> bool {
        self.restricting
    }
}

/// The session side of one session over `B`, driven like the session loop drives it.
pub(super) struct Harness<B = FakeBackend> {
    pub(super) hub: WebAuthnHub,
    pub(super) redirect: WebAuthnRedirect,
    pub(super) backend: Arc<B>,
    pub(super) prompter: Arc<FakePrompter>,
    pub(super) sites: Arc<FakeSites>,
    pub(super) events: Vec<RdpEvent>,
}

impl<B: WebAuthnBackend + 'static> Harness<B> {
    /// The prompt is on when `prompt` names the answer.
    pub(super) fn build(backend: B, prompt: Option<Answer>, sites: FakeSites) -> Self {
        Self::with_prompter(
            backend,
            FakePrompter::new(prompt.unwrap_or(Answer::Deny)),
            prompt.is_some(),
            sites,
        )
    }

    pub(super) fn with_prompter(
        backend: B,
        prompter: FakePrompter,
        prompt: bool,
        sites: FakeSites,
    ) -> Self {
        let backend = Arc::new(backend);
        let prompter = Arc::new(prompter);
        let sites = Arc::new(sites);
        let redirect = WebAuthnRedirect::new(backend.clone(), prompter.clone(), REMOTE_HOST)
            .with_prompt(prompt)
            .with_site_filter(sites.clone());
        Self {
            hub: WebAuthnHub::new(redirect.clone()),
            redirect,
            backend,
            prompter,
            sites,
            events: Vec::new(),
        }
    }

    /// A new channel instance, as for every RPC of a Windows server.
    fn channel(&self) -> WebAuthnChannel {
        WebAuthnChannel {
            shared: self.hub.shared.clone(),
        }
    }

    /// The answer that comes back at once, if any.
    pub(super) fn send(&mut self, channel_id: u32, request: &[u8]) -> Option<RdpewaResponse> {
        let messages = self
            .channel()
            .process(channel_id, request)
            .expect("the channel never fails");
        assert!(messages.len() <= 1, "one answer per request");
        messages.first().map(|message| {
            RdpewaResponse::decode(&encode_vec(message.as_ref()).expect("encode")).expect("answer")
        })
    }

    /// The next thing the session loop would do; panics after a long (test clock) wait.
    async fn next(&mut self) -> WebAuthnOutput {
        tokio::time::timeout(Duration::from_secs(3600), self.hub.next())
            .await
            .expect("an answer or event")
    }

    /// The answer to `request` on `channel_id`, now or later; events seen meanwhile are kept.
    pub(super) async fn answer(&mut self, channel_id: u32, request: &[u8]) -> RdpewaResponse {
        if let Some(response) = self.send(channel_id, request) {
            return response;
        }
        self.later(channel_id).await
    }

    pub(super) async fn later(&mut self, channel_id: u32) -> RdpewaResponse {
        loop {
            match self.next().await {
                WebAuthnOutput::Response {
                    channel_id: on,
                    response,
                } => {
                    assert_eq!(on, channel_id, "answered on the request's channel");
                    return RdpewaResponse::decode(&response).expect("answer");
                }
                WebAuthnOutput::Event(event) => self.events.push(event),
            }
        }
    }

    /// Lets the hub handle what is ready without waiting.
    pub(super) async fn settle(&mut self) {
        while let Ok(output) = tokio::time::timeout(Duration::ZERO, self.hub.next()).await {
            match output {
                WebAuthnOutput::Event(event) => self.events.push(event),
                WebAuthnOutput::Response { .. } => panic!("unexpected answer: {output:?}"),
            }
        }
    }

    fn requested(&self) -> usize {
        self.events
            .iter()
            .filter(|event| matches!(event, RdpEvent::WebAuthnRequested { .. }))
            .count()
    }

    fn finished(&self) -> usize {
        self.events
            .iter()
            .filter(|event| matches!(event, RdpEvent::WebAuthnFinished))
            .count()
    }
}

impl Harness {
    /// No prompt, every site allowed, the backend answers at once.
    fn new() -> Self {
        Self::build(FakeBackend::default(), None, FakeSites::new(true))
    }

    fn prompting(answer: Answer) -> Self {
        Self::build(FakeBackend::default(), Some(answer), FakeSites::new(true))
    }
}

pub(super) fn hresult(response: &RdpewaResponse) -> Hresult {
    Hresult(response.hresult)
}

/// The request guard's verdict through the whole pipeline: the HRESULT, and no backend call.
async fn refused(ceremony: &Ceremony, expected: Hresult) {
    let mut h = Harness::new();
    let response = h.answer(1, &ceremony.encode()).await;
    assert_eq!(hresult(&response), expected);
    assert_eq!(h.backend.calls(), 0, "the backend saw a refused request");
    assert!(
        h.sites.asked().is_empty(),
        "the site filter saw a refused request"
    );
}

/// The `rdp_webauthn_decode` fuzz target compiles `guard.rs` in by path with only
/// `ironrdp-rdpewa` and `sha2`; anything else it imports breaks that build.
#[test]
fn guard_source_is_self_contained() {
    let source = include_str!("guard.rs");
    let code = source
        .split("#[cfg(test)]\nmod tests")
        .next()
        .expect("source");
    assert!(!code.contains("crate::"), "guard.rs names a crate module");
    for line in code.lines().map(str::trim_start) {
        if line.starts_with("use ") {
            assert!(
                [
                    "use std::",
                    "use ironrdp_rdpewa::",
                    "use sha2::",
                    "use super::MAX_JSON_NESTING;"
                ]
                .iter()
                .any(|allowed| line.starts_with(allowed)),
                "guard.rs imports outside its own crate set: {line}"
            );
        }
    }
}

/// An encoded DRDYNVC PDU from the server.
fn from_server(pdu: DrdynvcServerPdu) -> Vec<u8> {
    encode_vec(&pdu).expect("server PDU")
}

fn to_client(messages: Vec<ironrdp_svc::SvcMessage>) -> Vec<DrdynvcClientPdu> {
    messages
        .iter()
        .map(|message| {
            let bytes = message.encode_unframed_pdu().expect("client PDU");
            DrdynvcClientPdu::decode(&mut ReadCursor::new(&bytes)).expect("decoded")
        })
        .collect()
}

fn open(drdynvc: &mut DrdynvcClient, channel_id: u32) -> CreationStatus {
    let request = from_server(DrdynvcServerPdu::Create(CreateRequestPdu::new(
        channel_id,
        CHANNEL_NAME.to_owned(),
    )));
    to_client(drdynvc.process(&request).expect("create"))
        .into_iter()
        .find_map(|pdu| match pdu {
            DrdynvcClientPdu::Create(response) => Some(response.creation_status()),
            _ => None,
        })
        .expect("a create response")
}

/// Sends `request` on an open channel; the data the client answers with right away.
fn data(drdynvc: &mut DrdynvcClient, channel_id: u32, request: &[u8]) -> Vec<RdpewaResponse> {
    let pdu = from_server(DrdynvcServerPdu::Data(DrdynvcDataPdu::Data(DataPdu::new(
        channel_id,
        request.to_vec(),
    ))));
    to_client(drdynvc.process(&pdu).expect("data"))
        .into_iter()
        .filter_map(|pdu| match pdu {
            DrdynvcClientPdu::Data(DrdynvcDataPdu::Data(data)) => {
                Some(RdpewaResponse::decode(data.data()).expect("answer"))
            }
            _ => None,
        })
        .collect()
}

#[test]
fn without_webauthn_in_the_config_the_server_cannot_open_the_channel() {
    let hub = WebAuthnHub::for_channels(&ChannelConfig::default());
    assert!(hub.is_none());
    let mut drdynvc = dynamic_channels(DrdynvcClient::new(), hub.as_ref());
    assert_eq!(open(&mut drdynvc, 3), CreationStatus::NO_LISTENER);

    let h = Harness::new();
    let config = ChannelConfig {
        webauthn: Some(h.redirect.clone()),
        ..ChannelConfig::default()
    };
    let hub = WebAuthnHub::for_channels(&config).expect("on");
    let mut drdynvc = dynamic_channels(DrdynvcClient::new(), Some(&hub));
    assert_eq!(open(&mut drdynvc, 3), CreationStatus::OK);
    // Every RPC may come on a channel of its own.
    assert_eq!(open(&mut drdynvc, 4), CreationStatus::OK);
}

#[tokio::test]
async fn api_version_and_iuvpaa_come_from_the_backend() {
    let mut h = Harness::prompting(Answer::Deny);
    let version = h
        .answer(1, &command(RpcCommand::ApiVersion, None, None))
        .await;
    assert_eq!(hresult(&version), Hresult::S_OK);
    assert_eq!(version.payload, 4u32.to_le_bytes());
    let uvpaa = h.answer(2, &command(RpcCommand::Iuvpaa, None, None)).await;
    assert_eq!(
        (hresult(&uvpaa), uvpaa.payload.as_slice()),
        (Hresult::S_OK, &[0u8, 0, 0, 0][..])
    );
    assert!(
        h.prompter.asked().is_empty(),
        "no prompt for API_VERSION or IUVPAA"
    );
}

#[tokio::test]
async fn raw_commands_need_a_raw_path_and_are_never_prompted() {
    let mut h = Harness::prompting(Answer::Deny);
    let list = command(RpcCommand::GetAuthenticatorList, None, None);
    assert_eq!(hresult(&h.answer(1, &list).await), Hresult::E_NOTIMPL);
    let credentials = command(RpcCommand::GetCredentials, None, Some(RP_ID));
    assert_eq!(
        hresult(&h.answer(1, &credentials).await),
        Hresult::E_NOTIMPL
    );

    let mut h = Harness::build(
        FakeBackend {
            raw_path: true,
            ..FakeBackend::default()
        },
        Some(Answer::Deny),
        FakeSites::new(true),
    );
    let response = h.answer(1, &credentials).await;
    assert_eq!(
        (hresult(&response), response.payload.as_slice()),
        (Hresult::S_OK, &[0xa0][..])
    );
    assert_eq!(
        *h.backend.raw.lock().expect("raw"),
        std::slice::from_ref(&credentials),
        "unchanged"
    );
    assert!(h.prompter.asked().is_empty());
}

#[tokio::test]
async fn an_unknown_command_is_not_implemented() {
    let request = encode_to_vec(&text_map(&[("command", CborValue::Unsigned(99))])).expect("map");
    let mut h = Harness::new();
    assert_eq!(hresult(&h.answer(1, &request).await), Hresult::E_NOTIMPL);
    assert_eq!(h.backend.calls(), 0);
}

#[tokio::test]
async fn valid_requests_reach_the_backend_with_the_validated_fields() {
    for ceremony in [
        Ceremony::get_assertion(),
        Ceremony::make_credential(),
        Ceremony::get_assertion().hash_only(),
    ] {
        let mut h = Harness::new();
        let response = h.answer(1, &ceremony.encode()).await;
        assert_eq!(hresult(&response), Hresult::S_OK);
        let payload = WebAuthnResponsePayload::decode(&response.payload).expect("payload");
        assert_eq!(payload.response, assertion_payload().response);
        let begun = h.backend.begun.lock().expect("begun");
        let operation = &begun[0];
        assert_eq!(operation.kind(), ceremony.kind);
        assert_eq!(operation.rp_id(), RP_ID);
        assert_eq!(
            operation.client_data_hash().as_slice(),
            ceremony.hash.as_slice()
        );
        assert_eq!(
            operation.client_data_json(),
            ceremony.client_data_json.as_deref()
        );
        assert_eq!(operation.cancellation_id(), Some(&CANCELLATION_ID[..]));
        assert_eq!(operation.transaction_id(), TRANSACTION_ID);
        assert_eq!(operation.timeout(), Duration::from_secs(60));
        assert_eq!(operation.original_request(), ceremony.encode());
        assert_eq!(operation.ctap_command()[0], ceremony.kind.subcommand());
        assert_eq!(&operation.ctap_command()[1..], operation.ctap_map());
    }
}

#[tokio::test]
async fn an_outer_rp_id_that_differs_from_the_ctap_rp_id_is_refused() {
    let mut ceremony = Ceremony::get_assertion();
    ceremony.outer_rp_id = Some("other.example.com".to_owned());
    refused(&ceremony, Hresult::E_INVALIDARG).await;
    let mut ceremony = Ceremony::make_credential();
    ceremony.outer_rp_id = Some("other.example.com".to_owned());
    refused(&ceremony, Hresult::E_INVALIDARG).await;
}

#[tokio::test]
async fn client_data_json_that_does_not_hash_to_the_ctap_hash_is_refused() {
    let mut ceremony = Ceremony::get_assertion();
    ceremony.client_data_json = Some(client_data("webauthn.get", "https://login.example.com:1"));
    refused(&ceremony, Hresult::E_INVALIDARG).await;
}

#[tokio::test]
async fn client_data_json_of_the_other_operation_is_refused() {
    let ceremony =
        Ceremony::get_assertion().with_client_data(client_data("webauthn.create", ORIGIN));
    refused(&ceremony, Hresult::E_INVALIDARG).await;
    let ceremony =
        Ceremony::make_credential().with_client_data(client_data("webauthn.get", ORIGIN));
    refused(&ceremony, Hresult::E_INVALIDARG).await;
}

#[tokio::test]
async fn an_rp_id_that_is_not_the_origin_host_or_its_parent_is_refused() {
    let mut ceremony = Ceremony::get_assertion();
    ceremony.ctap_rp_id = "evil.example".to_owned();
    ceremony.outer_rp_id = Some("evil.example".to_owned());
    refused(&ceremony, Hresult::E_INVALIDARG).await;
    // The parent domain of the origin is a valid rp id.
    let mut parent = Ceremony::get_assertion();
    parent.ctap_rp_id = "example.com".to_owned();
    parent.outer_rp_id = Some("example.com".to_owned());
    let mut h = Harness::new();
    assert_eq!(hresult(&h.answer(1, &parent.encode()).await), Hresult::S_OK);
}

#[tokio::test]
async fn subcommands_other_than_make_credential_and_get_assertion_are_refused() {
    for subcommand in [0x00, 0x03, 0x04, 0x06, 0x07, 0x0a, 0x0d] {
        let mut ceremony = Ceremony::get_assertion();
        ceremony.subcommand = subcommand;
        refused(&ceremony, Hresult::E_INVALIDARG).await;
    }
}

#[tokio::test]
async fn a_client_data_hash_of_31_bytes_is_refused() {
    let mut ceremony = Ceremony::get_assertion().hash_only();
    ceremony.hash.truncate(31);
    refused(&ceremony, Hresult::E_INVALIDARG).await;
}

#[tokio::test]
async fn a_request_over_64_kib_is_refused() {
    let mut ceremony = Ceremony::get_assertion();
    ceremony.extra = vec![(0x20, CborValue::Bytes(vec![0x41; 70 * 1024]))];
    assert!(ceremony.encode().len() > MAX_REQUEST_BYTES);
    refused(&ceremony, Hresult::E_INVALIDARG).await;
    // The same request without the padding passes.
    ceremony.extra.clear();
    let mut h = Harness::new();
    assert_eq!(
        hresult(&h.answer(1, &ceremony.encode()).await),
        Hresult::S_OK
    );
}

#[tokio::test]
async fn u2f_only_requests_are_not_implemented() {
    for flag in [0x0002_0000, 0x0800_0000] {
        let mut ceremony = Ceremony::get_assertion();
        ceremony.flags = flag;
        refused(&ceremony, Hresult::E_NOTIMPL).await;
    }
}

#[tokio::test]
async fn a_second_ceremony_while_one_runs_is_busy() {
    let mut h = Harness::build(FakeBackend::holding(), None, FakeSites::new(true));
    assert!(
        h.send(1, &Ceremony::get_assertion().encode()).is_none(),
        "in progress"
    );
    let second = h.answer(2, &Ceremony::make_credential().encode()).await;
    assert_eq!(hresult(&second), Hresult::E_BUSY);
    assert_eq!(h.backend.calls(), 1, "the second never reached the backend");
    // Once the first is answered, the next one may run.
    h.backend.release().webauthn(&assertion_payload());
    assert_eq!(hresult(&h.later(1).await), Hresult::S_OK);
    assert!(h.send(3, &Ceremony::get_assertion().encode()).is_none());
    assert_eq!(h.backend.calls(), 2);
}

#[tokio::test]
async fn the_backend_gets_only_the_keys_the_guard_knows() {
    let mut ceremony = Ceremony::get_assertion();
    ceremony.extra = vec![
        (0x63, CborValue::Bytes(vec![0xde, 0xad])),
        // pinUvAuthParam and pinUvAuthProtocol only the local backend can compute.
        (6, CborValue::Bytes(vec![0x11; 16])),
        (7, CborValue::Unsigned(1)),
    ];
    let mut h = Harness::new();
    assert_eq!(
        hresult(&h.answer(1, &ceremony.encode()).await),
        Hresult::S_OK
    );
    let begun = h.backend.begun.lock().expect("begun");
    let map = decode_all(begun[0].ctap_map())
        .and_then(CborValue::into_map)
        .expect("map");
    let keys: Vec<_> = map.keys().cloned().collect();
    assert_eq!(
        keys,
        [
            CborKey::Int(1),
            CborKey::Int(2),
            CborKey::Int(3),
            CborKey::Int(5)
        ]
    );
    assert_eq!(
        map[&CborKey::Int(2)],
        CborValue::Bytes(ceremony.hash.clone())
    );
}

#[tokio::test]
async fn a_refused_site_gets_access_denied_before_any_prompt_or_backend_call() {
    for prompt in [Some(Answer::Allow), None] {
        let mut h = Harness::build(FakeBackend::default(), prompt, FakeSites::new(false));
        let response = h.answer(1, &Ceremony::get_assertion().encode()).await;
        assert_eq!(hresult(&response), Hresult::E_ACCESSDENIED);
        assert_eq!(h.sites.asked(), [RP_ID]);
        assert!(
            h.prompter.asked().is_empty(),
            "no question for a refused site"
        );
        assert_eq!(h.backend.calls(), 0);
        // The slot is free again.
        h.settle().await;
        assert_eq!(h.requested(), 0);
    }
    let mut h = Harness::build(
        FakeBackend::default(),
        Some(Answer::Allow),
        FakeSites::new(true),
    );
    let response = h.answer(1, &Ceremony::get_assertion().encode()).await;
    assert_eq!(hresult(&response), Hresult::S_OK);
    assert_eq!(h.prompter.asked().len(), 1);
}

#[tokio::test]
async fn a_restricting_filter_refuses_get_credentials_without_a_site() {
    let mut h = Harness::build(
        FakeBackend {
            raw_path: true,
            ..FakeBackend::default()
        },
        None,
        FakeSites::new(false),
    );
    let without = command(RpcCommand::GetCredentials, None, None);
    assert_eq!(
        hresult(&h.answer(1, &without).await),
        Hresult::E_ACCESSDENIED
    );
    let refused_site = command(RpcCommand::GetCredentials, None, Some(RP_ID));
    assert_eq!(
        hresult(&h.answer(1, &refused_site).await),
        Hresult::E_ACCESSDENIED
    );
    assert!(h.backend.raw.lock().expect("raw").is_empty());
}

#[tokio::test]
async fn a_structurally_refused_request_reaches_neither_the_filter_nor_the_prompt() {
    let mut h = Harness::build(
        FakeBackend::default(),
        Some(Answer::Allow),
        FakeSites::new(true),
    );
    let mut ceremony = Ceremony::get_assertion();
    ceremony.subcommand = 0x07;
    assert_eq!(
        hresult(&h.answer(1, &ceremony.encode()).await),
        Hresult::E_INVALIDARG
    );
    assert!(h.sites.asked().is_empty());
    assert!(h.prompter.asked().is_empty());
}

#[tokio::test]
async fn with_the_prompt_on_only_an_allow_lets_a_ceremony_reach_the_backend() {
    for ceremony in [Ceremony::get_assertion(), Ceremony::make_credential()] {
        let mut denied = Harness::prompting(Answer::Deny);
        let response = denied.answer(1, &ceremony.encode()).await;
        assert_eq!(hresult(&response), Hresult::NTE_USER_CANCELLED);
        assert_eq!(
            denied.backend.calls(),
            0,
            "a denied ceremony reached the backend"
        );
        denied.settle().await;
        assert_eq!((denied.requested(), denied.finished()), (1, 1));

        let mut allowed = Harness::prompting(Answer::Allow);
        let response = allowed.answer(1, &ceremony.encode()).await;
        assert_eq!(hresult(&response), Hresult::S_OK);
        assert_eq!(allowed.backend.calls(), 1);
        let asked = allowed.prompter.asked();
        assert_eq!(
            asked,
            [AllowRequest {
                rp_id: RP_ID.to_owned(),
                remote_host: REMOTE_HOST.to_owned(),
                kind: ceremony.kind,
                timeout: Duration::from_secs(60),
            }]
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_unanswered_question_is_denied_after_the_request_timeout() {
    let mut h = Harness::prompting(Answer::Never);
    let mut ceremony = Ceremony::get_assertion();
    ceremony.timeout_ms = 30_000;
    let started = tokio::time::Instant::now();
    let response = h.answer(1, &ceremony.encode()).await;
    assert_eq!(hresult(&response), Hresult::NTE_USER_CANCELLED);
    assert_eq!(started.elapsed(), Duration::from_secs(30));
    assert_eq!(h.backend.calls(), 0);
    assert!(h.prompter.dismissed(), "the question is dismissed");
}

#[tokio::test]
async fn a_cancel_during_the_question_dismisses_it_as_deny() {
    let mut h = Harness::prompting(Answer::Never);
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    h.settle().await;
    assert_eq!(h.prompter.asked().len(), 1);
    // The cancel comes on a channel of its own.
    let ack = h.answer(2, &cancel(&CANCELLATION_ID)).await;
    assert_eq!(hresult(&ack), Hresult::S_OK);
    let response = h.later(1).await;
    assert_eq!(hresult(&response), Hresult::NTE_USER_CANCELLED);
    assert!(h.prompter.dismissed());
    assert_eq!(h.backend.calls(), 0);
    assert!(h.backend.cancelled().is_empty(), "the backend never had it");
}

#[tokio::test]
async fn a_second_request_during_the_question_is_busy_and_not_asked() {
    let mut h = Harness::prompting(Answer::Never);
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    h.settle().await;
    let second = h.answer(2, &Ceremony::make_credential().encode()).await;
    assert_eq!(hresult(&second), Hresult::E_BUSY);
    assert_eq!(h.prompter.asked().len(), 1, "one question");
}

#[tokio::test]
async fn with_the_prompt_off_ceremonies_go_straight_to_the_backend() {
    for ceremony in [Ceremony::get_assertion(), Ceremony::make_credential()] {
        let mut h = Harness::new();
        assert_eq!(
            hresult(&h.answer(1, &ceremony.encode()).await),
            Hresult::S_OK
        );
        assert_eq!(h.backend.calls(), 1);
        assert!(h.prompter.asked().is_empty());
    }
}

#[tokio::test]
async fn a_cancel_on_a_new_channel_reaches_the_backend() {
    let mut h = Harness::build(FakeBackend::holding(), None, FakeSites::new(true));
    let mut drdynvc = dynamic_channels(DrdynvcClient::new(), Some(&h.hub));
    assert_eq!(open(&mut drdynvc, 5), CreationStatus::OK);
    assert!(data(&mut drdynvc, 5, &Ceremony::get_assertion().encode()).is_empty());
    let operation = h.backend.held.lock().expect("held")[0]
        .operation()
        .expect("an operation");

    // An unknown id is acknowledged and changes nothing.
    assert_eq!(open(&mut drdynvc, 6), CreationStatus::OK);
    let ack = data(&mut drdynvc, 6, &cancel(&[0x99; 16]));
    assert_eq!(ack.iter().map(hresult).collect::<Vec<_>>(), [Hresult::S_OK]);
    assert!(h.backend.cancelled().is_empty());

    assert_eq!(open(&mut drdynvc, 7), CreationStatus::OK);
    let ack = data(&mut drdynvc, 7, &cancel(&CANCELLATION_ID));
    assert_eq!(ack.iter().map(hresult).collect::<Vec<_>>(), [Hresult::S_OK]);
    assert_eq!(h.backend.cancelled(), [operation]);

    // The backend answers the cancelled ceremony on its channel.
    h.backend.release().hresult(Hresult::NTE_USER_CANCELLED);
    assert_eq!(hresult(&h.later(5).await), Hresult::NTE_USER_CANCELLED);
}

#[tokio::test]
async fn the_users_cancel_reaches_the_backend_only_while_the_authenticator_works() {
    let mut h = Harness::build(FakeBackend::holding(), None, FakeSites::new(true));
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    let (operation, cancel) = {
        let held = h.backend.held.lock().expect("held");
        (
            held[0].operation().expect("operation"),
            held[0].canceller().expect("canceller"),
        )
    };
    cancel.cancel();
    assert_eq!(h.backend.cancelled(), [operation]);

    h.backend.release().hresult(Hresult::NTE_USER_CANCELLED);
    assert_eq!(hresult(&h.later(1).await), Hresult::NTE_USER_CANCELLED);
    cancel.cancel();
    assert_eq!(
        h.backend.cancelled(),
        [operation],
        "a finished ceremony is not cancelled again"
    );
}

#[tokio::test]
async fn the_users_cancel_during_the_question_leaves_the_backend_alone() {
    let mut h = Harness::prompting(Answer::Never);
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    h.settle().await;
    let id = h
        .hub
        .shared
        .state()
        .in_flight
        .as_ref()
        .expect("in flight")
        .id;
    h.hub.shared.cancel_by_user(id);
    assert!(h.backend.cancelled().is_empty());
}

#[tokio::test]
async fn a_lost_connection_cancels_the_ceremony_and_drops_its_late_answer() {
    let mut h = Harness::build(FakeBackend::holding(), None, FakeSites::new(true));
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    h.settle().await;
    assert_eq!(h.requested(), 1);
    let operation = h.backend.held.lock().expect("held")[0]
        .operation()
        .expect("operation");
    assert!(matches!(
        h.hub.cancel_all(),
        Some(RdpEvent::WebAuthnFinished)
    ));
    assert_eq!(h.backend.cancelled(), [operation]);
    assert!(h.hub.cancel_all().is_none(), "nothing left to cancel");

    h.backend.release().webauthn(&assertion_payload());
    h.settle().await;
    // A new connection starts with a free slot.
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    assert_eq!(h.backend.calls(), 2);
}

#[tokio::test]
async fn a_lost_connection_dismisses_an_open_question() {
    let mut h = Harness::prompting(Answer::Never);
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    h.settle().await;
    assert!(!h.prompter.dismissed());
    assert!(h.hub.cancel_all().is_some());
    assert!(h.prompter.dismissed());
    h.settle().await;
    assert_eq!(h.backend.calls(), 0);
    assert!(h.backend.cancelled().is_empty());
}

#[tokio::test]
async fn a_reply_dropped_unanswered_frees_the_slot() {
    let mut h = Harness::build(FakeBackend::holding(), None, FakeSites::new(true));
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    drop(h.backend.release());
    h.settle().await;
    assert_eq!((h.requested(), h.finished()), (1, 1));
    assert!(
        h.send(2, &Ceremony::get_assertion().encode()).is_none(),
        "not busy"
    );
}

/// Every tracing event of this thread, formatted.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn hex(bytes: &[u8]) -> [String; 4] {
    let lower: Vec<_> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let upper: Vec<_> = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
    [
        lower.join(""),
        upper.join(""),
        lower.join(" "),
        format!("{bytes:?}"),
    ]
}

/// Every tracing event of this thread while `scenario` runs, formatted. The scenario runs twice
/// and only the second run is kept: a test on another thread may have registered one of its
/// callsites before this subscriber existed and cached it as never enabled, and the interest
/// cache can only be rebuilt once every callsite is registered.
pub(super) async fn capture_log<F, Run>(scenario: F) -> String
where
    F: Fn() -> Run,
    Run: Future<Output = ()>,
{
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .without_time()
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    scenario().await;
    tracing::callsite::rebuild_interest_cache();
    captured.0.lock().expect("log").clear();
    scenario().await;
    String::from_utf8_lossy(&captured.0.lock().expect("log")).into_owned()
}

/// No request content reaches the log at any level, and the rpId stays below INFO.
#[tokio::test]
async fn the_log_carries_no_request_content() {
    let log = capture_log(|| async {
        let ceremonies = [
            Ceremony::get_assertion(),
            Ceremony::make_credential(),
            Ceremony::get_assertion().hash_only(),
        ];
        for ceremony in &ceremonies {
            for prompt in [None, Some(Answer::Allow), Some(Answer::Deny)] {
                let mut h = Harness::build(FakeBackend::default(), prompt, FakeSites::new(true));
                h.answer(1, &ceremony.encode()).await;
            }
            let mut refused_site =
                Harness::build(FakeBackend::default(), None, FakeSites::new(false));
            refused_site.answer(1, &ceremony.encode()).await;
            let mut wrong = ceremony.clone();
            wrong.outer_rp_id = Some("other.example.com".to_owned());
            Harness::new().answer(1, &wrong.encode()).await;
        }
        let mut h = Harness::build(FakeBackend::holding(), None, FakeSites::new(true));
        h.answer(1, &command(RpcCommand::ApiVersion, None, None))
            .await;
        assert!(h.send(1, &Ceremony::make_credential().encode()).is_none());
        h.answer(2, &cancel(&CANCELLATION_ID)).await;
        h.backend.release().webauthn(&assertion_payload());
        h.later(1).await;
    })
    .await;

    assert!(
        log.contains("WebAuthn request answered"),
        "the capture sees the channel:\n{log}"
    );
    assert!(
        log.contains("WebAuthn request refused"),
        "and the guard:\n{log}"
    );
    let json = client_data("webauthn.get", ORIGIN);
    let hash = sha256(&json);
    let mut forbidden = vec![
        String::from_utf8_lossy(&json).into_owned(),
        CHALLENGE.to_owned(),
        USER_NAME.to_owned(),
        "Alice Fixture".to_owned(),
        String::from_utf8_lossy(USER_ID).into_owned(),
    ];
    for bytes in [
        &hash[..],
        &CREDENTIAL_ID,
        &CANCELLATION_ID,
        &TRANSACTION_ID,
        USER_ID,
    ] {
        forbidden.extend(hex(bytes));
    }
    for form in forbidden {
        assert!(!log.contains(&form), "{form} leaked:\n{log}");
    }
    for line in log.lines() {
        let level = line.trim_start();
        if level.starts_with("INFO") || level.starts_with("WARN") || level.starts_with("ERROR") {
            assert!(
                line.contains("refused by site policy") || !line.contains(RP_ID),
                "the rpId above DEBUG: {line}"
            );
        }
    }
}

/// The site refusal is the one line above DEBUG that names the rpId, and it names nothing else
/// of the request.
#[tokio::test]
async fn a_site_refusal_logs_one_audit_line_with_the_site_and_no_request_content() {
    let log = capture_log(|| async {
        let mut h = Harness::build(FakeBackend::default(), None, FakeSites::new(false));
        h.answer(1, &Ceremony::get_assertion().encode()).await;
    })
    .await;

    let audit: Vec<_> = log
        .lines()
        .filter(|line| line.contains("webauthn request refused by site policy"))
        .collect();
    assert_eq!(audit.len(), 1, "{log}");
    assert!(
        audit[0].contains(RP_ID) && audit[0].contains(REMOTE_HOST),
        "{log}"
    );
    let json = client_data("webauthn.get", ORIGIN);
    let mut forbidden = vec![
        String::from_utf8_lossy(&json).into_owned(),
        CHALLENGE.to_owned(),
        USER_NAME.to_owned(),
    ];
    for bytes in [
        &sha256(&json)[..],
        &CREDENTIAL_ID,
        &CANCELLATION_ID,
        USER_ID,
    ] {
        forbidden.extend(hex(bytes));
    }
    for form in forbidden {
        assert!(!log.contains(&form), "{form} leaked:\n{log}");
    }
}
