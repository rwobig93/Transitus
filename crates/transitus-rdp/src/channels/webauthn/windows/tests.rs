//! The Windows backend over a recording fake of the plugin seam and a fake public API, driven
//! through the real channel pipeline.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ironrdp_rdpewa::pdu::{RdpewaRequest, RdpewaResponse, RpcCommand};
use ironrdp_svc::ChannelFlags;

use super::super::tests::{
    Answer, CANCELLATION_ID, Ceremony, FakeBackend, FakeSites, Harness, assertion_payload, cancel,
    command, hresult,
};
use super::super::{Hresult, ResponsePdu};
use super::*;

/// What the fake plugin saw.
#[derive(Default)]
struct PluginLog {
    loads: usize,
    opened: Vec<u32>,
    delivered: Vec<(u32, Vec<u8>)>,
    closed: Vec<u32>,
    dropped: bool,
}

#[derive(Clone, Copy)]
enum Mode {
    /// Answers every request at once with S_OK and an assertion.
    Answer,
    /// Holds a ceremony until a CANCEL_CUR_OP names it, then answers it NTE_USER_CANCELLED.
    HoldUntilCancel,
    /// Never writes.
    Silent,
}

struct FakePlugin {
    log: Arc<Mutex<PluginLog>>,
    sink: WriteSink,
    mode: Mode,
    held: Option<u32>,
}

fn ok_answer() -> Vec<u8> {
    RdpewaResponse::with_payload(
        Hresult::S_OK.code(),
        assertion_payload().encode().expect("payload"),
    )
    .to_bytes()
}

impl Plugin for FakePlugin {
    fn open(&mut self, channel_id: u32) {
        self.log.lock().expect("log").opened.push(channel_id);
    }

    fn deliver(&mut self, channel_id: u32, request: &[u8]) {
        self.log
            .lock()
            .expect("log")
            .delivered
            .push((channel_id, request.to_vec()));
        let command = RdpewaRequest::decode(request).expect("a request").command;
        match (self.mode, command) {
            (Mode::Answer, _) => (self.sink)(channel_id, ok_answer()),
            (Mode::HoldUntilCancel, RpcCommand::CancelCurOp) => {
                (self.sink)(channel_id, RdpewaResponse::from_hresult(0).to_bytes());
                if let Some(held) = self.held.take() {
                    let cancelled = Hresult::NTE_USER_CANCELLED.code();
                    (self.sink)(held, RdpewaResponse::from_hresult(cancelled).to_bytes());
                }
            }
            (Mode::HoldUntilCancel, _) => self.held = Some(channel_id),
            (Mode::Silent, _) => {}
        }
    }

    fn close(&mut self, channel_id: u32) {
        self.log.lock().expect("log").closed.push(channel_id);
    }
}

impl Drop for FakePlugin {
    fn drop(&mut self) {
        self.log.lock().expect("log").dropped = true;
    }
}

fn plugin(mode: Mode, limits: PluginLimits) -> (PluginBackend, Arc<Mutex<PluginLog>>) {
    let log = Arc::new(Mutex::new(PluginLog::default()));
    let seen = log.clone();
    let loader: PluginLoader = Box::new(move |sink| {
        seen.lock().expect("log").loads += 1;
        Ok(Box::new(FakePlugin {
            log: seen,
            sink,
            mode,
            held: None,
        }) as Box<dyn Plugin>)
    });
    let backend = PluginBackend::spawn_with(loader, limits).expect("plugin thread");
    (backend, log)
}

/// A session whose backend uses the fake plugin, with the public API fake beside it.
fn with_plugin(
    mode: Mode,
    prompt: Option<Answer>,
    sites: FakeSites,
) -> (Harness<WindowsBackend>, Arc<Mutex<PluginLog>>) {
    let (plugin, log) = plugin(mode, PluginLimits::default());
    let backend = WindowsBackend::new(Some(plugin), Arc::new(FakeBackend::default()));
    (Harness::build(backend, prompt, sites), log)
}

/// A session without the plugin, and its public API fake.
fn without_plugin() -> (Harness<WindowsBackend>, Arc<FakeBackend>) {
    let public = Arc::new(FakeBackend::default());
    let backend = WindowsBackend::new(None, public.clone());
    (Harness::build(backend, None, FakeSites::new(true)), public)
}

/// Waits (real time, the plugin thread is a thread) until `done` holds for the log.
fn wait_for(log: &Mutex<PluginLog>, done: impl Fn(&PluginLog) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !done(&log.lock().expect("log")) {
        assert!(
            Instant::now() < deadline,
            "the plugin thread did not get there"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn the_plugin_is_webauthn_dll_in_the_system_directory() {
    let path = plugin_path().expect("the system directory");
    assert!(path.is_absolute(), "{}", path.display());
    assert_eq!(
        path.file_name().and_then(|name| name.to_str()),
        Some("webauthn.dll")
    );
    let system_root = std::env::var("SystemRoot").expect("SystemRoot");
    let expected = PathBuf::from(system_root)
        .join("System32")
        .join("webauthn.dll");
    assert!(
        path.to_string_lossy()
            .eq_ignore_ascii_case(&expected.to_string_lossy()),
        "{} is not {}",
        path.display(),
        expected.display()
    );
}

#[tokio::test]
async fn requests_the_guard_the_site_list_or_the_user_refuse_never_reach_the_plugin() {
    let mut malformed = Ceremony::get_assertion();
    malformed.subcommand = 0x07;
    let cases = [
        (
            malformed,
            Some(Answer::Allow),
            FakeSites::new(true),
            Hresult::E_INVALIDARG,
        ),
        (
            Ceremony::get_assertion(),
            Some(Answer::Allow),
            FakeSites::new(false),
            Hresult::E_ACCESSDENIED,
        ),
        (
            Ceremony::get_assertion().hash_only(),
            Some(Answer::Deny),
            FakeSites::new(true),
            Hresult::NTE_USER_CANCELLED,
        ),
        (
            Ceremony::make_credential(),
            Some(Answer::Deny),
            FakeSites::new(true),
            Hresult::NTE_USER_CANCELLED,
        ),
    ];
    for (ceremony, prompt, sites, expected) in cases {
        let (mut h, log) = with_plugin(Mode::Answer, prompt, sites);
        assert_eq!(hresult(&h.answer(1, &ceremony.encode()).await), expected);
        let log = log.lock().expect("log");
        assert_eq!(log.loads, 0, "the plugin was loaded for a refused request");
        assert!(log.delivered.is_empty() && log.opened.is_empty());
    }
}

#[tokio::test]
async fn an_allowed_ceremony_reaches_the_plugin_as_the_server_sent_it() {
    for ceremony in [
        Ceremony::get_assertion().hash_only(),
        Ceremony::make_credential(),
    ] {
        let (mut h, log) = with_plugin(Mode::Answer, Some(Answer::Allow), FakeSites::new(true));
        let response = h.answer(1, &ceremony.encode()).await;
        assert_eq!(hresult(&response), Hresult::S_OK);
        assert_eq!(
            response.to_bytes(),
            ok_answer(),
            "the plugin's bytes, unchanged"
        );
        let log = log.lock().expect("log");
        let delivered: Vec<_> = log
            .delivered
            .iter()
            .map(|(_, bytes)| bytes.clone())
            .collect();
        assert_eq!(delivered, [ceremony.encode()]);
        assert_eq!(
            log.opened, log.closed,
            "the channel instance is closed after the answer"
        );
        assert_eq!(log.loads, 1);
    }
}

#[tokio::test]
async fn raw_commands_go_to_the_plugin_unchanged() {
    let (mut h, log) = with_plugin(Mode::Answer, Some(Answer::Deny), FakeSites::new(true));
    let list = command(RpcCommand::GetAuthenticatorList, None, None);
    assert_eq!(hresult(&h.answer(1, &list).await), Hresult::S_OK);
    let log = log.lock().expect("log");
    assert_eq!(log.delivered[0].1, list);
    assert!(h.prompter.asked().is_empty());
}

#[tokio::test]
async fn a_cancel_reaches_the_plugin_and_the_plugin_answers_the_ceremony() {
    let (mut h, log) = with_plugin(Mode::HoldUntilCancel, None, FakeSites::new(true));
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    wait_for(&log, |log| log.delivered.len() == 1);
    assert_eq!(
        hresult(&h.answer(2, &cancel(&CANCELLATION_ID)).await),
        Hresult::S_OK
    );
    assert_eq!(hresult(&h.later(1).await), Hresult::NTE_USER_CANCELLED);

    let log = log.lock().expect("log");
    let forwarded = RdpewaRequest::decode(&log.delivered[1].1).expect("a request");
    assert_eq!(forwarded.command, RpcCommand::CancelCurOp);
    assert_eq!(forwarded.request_body, CANCELLATION_ID);
    assert_eq!(
        forwarded
            .webauthn_para
            .and_then(|para| para.cancellation_id)
            .as_deref(),
        Some(&CANCELLATION_ID[..])
    );
    assert_eq!(log.closed.len(), 2, "both channel instances are closed");
}

#[tokio::test]
async fn at_session_end_the_plugin_channels_close_and_the_plugin_is_dropped() {
    let limits = PluginLimits {
        cancel: Duration::from_millis(50),
        ..PluginLimits::default()
    };
    let (plugin, log) = plugin(Mode::Silent, limits);
    let backend = WindowsBackend::new(Some(plugin), Arc::new(FakeBackend::default()));
    let mut h = Harness::build(backend, None, FakeSites::new(true));
    assert!(h.send(1, &Ceremony::get_assertion().encode()).is_none());
    wait_for(&log, |log| log.delivered.len() == 1);
    // The session ends: the hub cancels, then everything is dropped. The silent plugin never
    // answers, so the cancelled ceremony's reply (which keeps the backend alive) is released
    // after the cancel limit and the plugin shuts down.
    drop(h);
    wait_for(&log, |log| log.dropped);
    let log = log.lock().expect("log");
    assert!(
        log.opened
            .iter()
            .all(|channel| log.closed.contains(channel))
    );
}

#[tokio::test]
async fn a_plugin_that_never_writes_is_answered_e_fail() {
    let limits = PluginLimits {
        raw: Duration::from_millis(50),
        ..PluginLimits::default()
    };
    let (plugin, log) = plugin(Mode::Silent, limits);
    let backend = WindowsBackend::new(Some(plugin), Arc::new(FakeBackend::default()));
    let mut h = Harness::build(backend, None, FakeSites::new(true));
    let list = command(RpcCommand::GetAuthenticatorList, None, None);
    assert_eq!(hresult(&h.answer(1, &list).await), Hresult::E_FAIL);
    wait_for(&log, |log| log.closed == log.opened);
}

#[tokio::test]
async fn a_plugin_that_cannot_load_answers_e_fail() {
    let loader: PluginLoader = Box::new(|_| Err("no plugin".to_owned()));
    let plugin = PluginBackend::spawn(loader).expect("plugin thread");
    let backend = WindowsBackend::new(Some(plugin), Arc::new(FakeBackend::default()));
    let mut h = Harness::build(backend, None, FakeSites::new(true));
    for _ in 0..2 {
        let response = h.answer(1, &Ceremony::get_assertion().encode()).await;
        assert_eq!(hresult(&response), Hresult::E_FAIL);
    }
}

#[tokio::test]
async fn without_the_plugin_only_requests_with_client_data_json_reach_the_public_api() {
    let (mut h, public) = without_plugin();
    for _ in 0..2 {
        let response = h
            .answer(1, &Ceremony::get_assertion().hash_only().encode())
            .await;
        assert_eq!(hresult(&response), Hresult::E_NOTIMPL);
    }
    h.settle().await;
    assert_eq!(
        public.calls(),
        0,
        "a hash-only request reached the public API"
    );
    let unsupported = h
        .events
        .iter()
        .filter(|event| matches!(event, RdpEvent::WebAuthnUnsupported))
        .count();
    assert_eq!(unsupported, 1, "reported once per session");

    let with_json = Ceremony::get_assertion();
    assert_eq!(
        hresult(&h.answer(1, &with_json.encode()).await),
        Hresult::S_OK
    );
    assert_eq!(public.calls(), 1);
    assert_eq!(
        public.begun.lock().expect("begun")[0].client_data_json(),
        with_json.client_data_json.as_deref()
    );

    let list = command(RpcCommand::GetAuthenticatorList, None, None);
    assert_eq!(hresult(&h.answer(1, &list).await), Hresult::E_NOTIMPL);
}

#[tokio::test]
async fn api_version_and_iuvpaa_come_from_the_public_api_with_the_plugin_too() {
    let (mut h, _log) = with_plugin(Mode::Answer, None, FakeSites::new(true));
    let version = h
        .answer(1, &command(RpcCommand::ApiVersion, None, None))
        .await;
    assert_eq!(
        version.payload,
        4u32.to_le_bytes(),
        "the fake public API's version"
    );
}

#[test]
fn a_long_plugin_write_is_put_back_together() {
    let response: Vec<u8> = (0..5000u32).map(|n| (n % 251) as u8).collect();
    let messages = ironrdp_dvc::encode_dvc_messages(
        9,
        vec![Box::new(ResponsePdu(response.clone()))],
        ChannelFlags::empty(),
    )
    .expect("encode");
    assert!(messages.len() > 1, "split into DATA_FIRST and DATA");
    assert_eq!(written_bytes(&messages).expect("decode"), response);
}

#[test]
fn a_forwarded_cancel_names_the_ceremony_only() {
    let request = cancel_request(&CANCELLATION_ID).expect("encode");
    let decoded = RdpewaRequest::decode(&request).expect("decode");
    assert_eq!(decoded.command, RpcCommand::CancelCurOp);
    assert!(decoded.client_data_json.is_none() && decoded.rp_id.is_none());
}
