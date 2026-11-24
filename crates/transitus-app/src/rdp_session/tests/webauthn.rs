//! WebAuthn redirection in an RDP tab: the plan, the Allow and PIN questions, the status of a
//! ceremony and the administrator's site list.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use transitus_core::settings::SiteAllowlist;
use transitus_rdp::channels::webauthn::{
    AllowRequest, CeremonyCancel, GuardedOperation, Hresult, OperationId, OperationKind,
    PinPurpose, Reply as BackendReply, SiteFilter, WebAuthnBackend, WebAuthnPrompter,
};
use transitus_rdp::{ChannelConfig, ConnectionInfo, Fingerprint, GatewayLimits};

use super::*;
use crate::rdp_session::channels::TabChannels;
use crate::rdp_session::webauthn::{
    AppWebAuthnPrompter, PolicySiteFilter, TouchAsk, WebAuthnAsk, WebAuthnStatus, WebAuthnWiring,
};

struct FakeBackend;

impl WebAuthnBackend for FakeBackend {
    fn api_version(&self) -> Result<u32, Hresult> {
        Ok(1)
    }

    fn is_uvpaa(&self) -> Result<bool, Hresult> {
        Ok(false)
    }

    fn begin(&self, _: GuardedOperation, _: BackendReply) -> Result<(), Hresult> {
        Err(Hresult::E_NOTIMPL)
    }

    fn cancel(&self, _: OperationId) {}
}

fn fake_backend() -> Option<Arc<dyn WebAuthnBackend>> {
    Some(Arc::new(FakeBackend))
}

fn no_backend() -> Option<Arc<dyn WebAuthnBackend>> {
    None
}

static PROBES: AtomicUsize = AtomicUsize::new(0);

fn counted_backend() -> Option<Arc<dyn WebAuthnBackend>> {
    PROBES.fetch_add(1, Ordering::SeqCst);
    fake_backend()
}

fn channels_with(webauthn: bool, prompt: bool) -> RdpChannelSettings {
    RdpChannelSettings {
        webauthn,
        webauthn_prompt: prompt,
        ..RdpChannelSettings::default()
    }
}

fn gate(change: impl FnOnce(&mut RdpChannelGate)) -> RdpChannelGate {
    let mut gate = RdpChannelGate::default();
    change(&mut gate);
    gate
}

fn wiring(backend: fn() -> Option<Arc<dyn WebAuthnBackend>>) -> WebAuthnWiring {
    let (asks, _) = mpsc::unbounded_channel();
    WebAuthnWiring {
        backend,
        prompter: Arc::new(AppWebAuthnPrompter::new(
            asks,
            TabId::test(1),
            1,
            "Win".into(),
        )),
        remote_host: "win.example".into(),
        sites: None,
    }
}

/// Plans a session and registers WebAuthn the way a connect does.
fn planned(
    settings: &RdpChannelSettings,
    gate: RdpChannelGate,
    backend: fn() -> Option<Arc<dyn WebAuthnBackend>>,
) -> (ChannelConfig, TabChannels) {
    let (mut config, mut channels, _) = TabChannels::plan(settings, gate);
    channels.redirect_webauthn(&mut config, wiring(backend));
    (config, channels)
}

fn request(rp_id: &str) -> AllowRequest {
    AllowRequest {
        rp_id: rp_id.into(),
        remote_host: "win.example".into(),
        kind: OperationKind::GetAssertion,
        timeout: Duration::from_secs(60),
    }
}

#[test]
fn a_session_with_webauthn_on_registers_the_channel_with_the_backend() {
    let (config, channels) = planned(
        &channels_with(true, true),
        RdpChannelGate::default(),
        fake_backend,
    );
    let redirect = config.webauthn.expect("registered");
    assert!(channels.redirects_webauthn());
    assert!(redirect.prompts());
    assert_eq!(
        redirect.remote_host(),
        "win.example",
        "the question names the saved host"
    );
}

#[test]
fn the_gate_the_session_and_the_missing_backend_each_keep_the_channel_off() {
    let forbidden = gate(|gate| gate.webauthn_redirection = false);
    let (config, channels) = planned(&channels_with(true, true), forbidden, fake_backend);
    assert!(config.webauthn.is_none() && !channels.redirects_webauthn());

    PROBES.store(0, Ordering::SeqCst);
    let (config, channels) = planned(
        &channels_with(false, true),
        RdpChannelGate::default(),
        counted_backend,
    );
    assert!(config.webauthn.is_none() && !channels.redirects_webauthn());
    assert_eq!(
        PROBES.load(Ordering::SeqCst),
        0,
        "a session without WebAuthn never asks for the backend"
    );

    let (config, channels) = planned(
        &channels_with(true, true),
        RdpChannelGate::default(),
        no_backend,
    );
    assert!(config.webauthn.is_none() && !channels.redirects_webauthn());
    assert!(channels.webauthn_unavailable(), "the tab says why");
}

#[test]
fn the_prompt_follows_the_session_and_a_policy_can_force_it() {
    let prompts = |settings: &RdpChannelSettings, gate| {
        planned(settings, gate, fake_backend)
            .0
            .webauthn
            .expect("on")
            .prompts()
    };
    let default_gate = RdpChannelGate::default();
    assert!(prompts(&channels_with(true, true), default_gate));
    assert!(!prompts(&channels_with(true, false), default_gate));
    let forced = gate(|gate| gate.webauthn_prompt_forced = true);
    assert!(prompts(&channels_with(true, false), forced));
}

#[test]
fn a_gateway_that_disables_all_redirection_turns_webauthn_off_with_its_warning() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    rdp.webauthn_backend = fake_backend;
    let mut windows = windows();
    let target = webauthn_session(dir.path());
    let tab = start_saved(&mut rdp, &mut windows, target.clone(), Some("pw"));
    assert!(rdp.entries[&tab].channels.redirects_webauthn());

    let connected = |limits| {
        RdpEvent::Connected(ConnectionInfo {
            security: RdpSecurity::Nla,
            certificate: Fingerprint::of(b"server"),
            endpoint: target.endpoint(),
            gateway_limits: Some(limits),
            h264_unavailable: None,
            graphics_pipeline_failed: None,
        })
    };
    send(
        &mut rdp,
        &mut windows,
        tab,
        connected(GatewayLimits {
            drive_off: true,
            ..GatewayLimits::default()
        }),
    );
    assert!(
        rdp.entries[&tab].channels.redirects_webauthn(),
        "single flags leave WebAuthn alone"
    );

    send(
        &mut rdp,
        &mut windows,
        tab,
        connected(GatewayLimits {
            clipboard_off: true,
            drive_off: true,
            webauthn_off: true,
        }),
    );
    assert!(!rdp.entries[&tab].channels.redirects_webauthn());
    let (_, warnings) = rdp.status(tab).expect("status");
    assert!(
        warnings
            .iter()
            .any(|warning| *warning == strings::RDP_GATEWAY_WEBAUTHN_OFF_WARNING),
        "{warnings:?}"
    );
}

fn webauthn_session(dir: &Path) -> RdpTarget {
    let mut session = saved(rdp(RdpSecurity::Nla, None));
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.host = "127.0.0.1".into();
        config.port = Some(1);
        config.channels.webauthn = Some(true);
    }
    TypedStore::<Session>::open(dir, STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("save");
    resolve(&session, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable")
}

/// A tab whose session has WebAuthn on, and the receiver of what its session threads post.
struct Tab {
    rdp: RdpSessions,
    windows: WindowModes,
    tab: TabId,
    asks: mpsc::UnboundedReceiver<WebAuthnAsk>,
    prompter: AppWebAuthnPrompter,
    _dir: tempfile::TempDir,
}

impl Tab {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut rdp = RdpSessions::default();
        rdp.open_system(dir.path(), VaultSlot::default(), false);
        rdp.webauthn_backend = fake_backend;
        let mut windows = windows();
        let target = webauthn_session(dir.path());
        let tab = start_saved(&mut rdp, &mut windows, target, Some("pw"));
        let asks = rdp.webauthn_rx.take().expect("the receiver");
        let generation = rdp.entries[&tab].generation;
        let prompter =
            AppWebAuthnPrompter::new(rdp.webauthn_asks.clone(), tab, generation, "Win".into());
        Self {
            rdp,
            windows,
            tab,
            asks,
            prompter,
            _dir: dir,
        }
    }

    /// Delivers everything the prompter posted so far, as the app does.
    fn deliver(&mut self) {
        while let Ok(ask) = self.asks.try_recv() {
            let _ = self.rdp.update(Message::WebAuthn(ask), &mut self.windows);
        }
    }

    fn answer(&mut self, message: prompt::Message) {
        let _ = self.rdp.update(Message::Prompt(message), &mut self.windows);
    }

    fn event(&mut self, event: RdpEvent) {
        send(&mut self.rdp, &mut self.windows, self.tab, event);
    }

    fn summary(&self) -> String {
        self.rdp.status(self.tab).expect("status").0
    }

    fn warnings(&self) -> Vec<String> {
        let (_, warnings) = self.rdp.status(self.tab).expect("status");
        warnings.into_iter().map(Cow::into_owned).collect()
    }
}

async fn pending<T>(future: &mut (impl std::future::Future<Output = T> + Unpin)) -> bool {
    tokio::time::timeout(Duration::from_millis(30), future)
        .await
        .is_err()
}

#[tokio::test]
async fn a_request_waits_for_the_users_allow_and_deny_answers_false() {
    let mut t = Tab::new();

    let mut allowed = t.prompter.allow(request("login.example.com"));
    t.deliver();
    assert!(t.rdp.has_prompt(), "the Allow question is on screen");
    assert_eq!(t.rdp.prompts.webauthn_pending(), 1);
    assert!(pending(&mut allowed).await, "nothing is allowed unasked");
    t.answer(prompt::Message::AllowWebAuthn);
    assert!(allowed.await);
    assert!(!t.rdp.has_prompt());

    let denied = t.prompter.allow(request("login.example.com"));
    t.deliver();
    t.answer(prompt::Message::Cancel);
    assert!(!denied.await, "Deny, and Escape, answer false");
    assert!(!t.rdp.has_prompt());
}

#[tokio::test]
async fn a_question_the_session_gave_up_on_is_withdrawn_and_closing_the_tab_denies_it() {
    let mut t = Tab::new();

    // The request timeout passed: the pipeline drops the future.
    drop(t.prompter.allow(request("a.example.com")));
    t.deliver();
    assert_eq!(t.rdp.prompts.webauthn_pending(), 1);
    t.rdp.prompts.prune();
    assert_eq!(
        t.rdp.prompts.webauthn_pending(),
        0,
        "nobody waits for it any more"
    );

    let waiting = t.prompter.allow(request("b.example.com"));
    let key = t.prompter.pin("b.example.com", 5, PinPurpose::Ceremony);
    t.deliver();
    assert_eq!(t.rdp.prompts.webauthn_pending(), 2);
    t.rdp.close(t.tab);
    assert!(!waiting.await, "closing the tab denies");
    assert!(key.await.is_none(), "closing the tab cancels the PIN");
    assert!(!t.rdp.has_prompt(), "the queue is empty");
}

#[tokio::test]
async fn the_pin_typed_in_the_dialog_reaches_the_backend_and_is_never_printed() {
    let mut t = Tab::new();

    let key = t.prompter.pin("login.example.com", 7, PinPurpose::Ceremony);
    t.deliver();
    assert_eq!(t.rdp.prompts.webauthn_pending(), 1);
    t.answer(prompt::Message::Submit);
    assert_eq!(
        t.rdp.prompts.webauthn_pending(),
        1,
        "an empty PIN is not sent"
    );
    let typed = prompt::Message::Pin("246810".into());
    assert!(!format!("{typed:?}").contains("246810"));
    t.answer(typed);
    t.answer(prompt::Message::Submit);
    let pin = key.await.expect("the PIN");
    assert_eq!(pin.expose_secret(), "246810");
    assert!(!t.rdp.has_prompt());

    let cancelled = t.prompter.pin("login.example.com", 7, PinPurpose::Ceremony);
    t.deliver();
    t.answer(prompt::Message::Cancel);
    assert!(cancelled.await.is_none(), "Cancel cancels the ceremony");
}

#[tokio::test]
async fn the_ending_ceremony_takes_its_pin_question_down() {
    let mut t = Tab::new();

    let key = t.prompter.pin("login.example.com", 3, PinPurpose::Ceremony);
    t.deliver();
    t.prompter.done();
    t.deliver();
    assert!(key.await.is_none());
    assert!(!t.rdp.has_prompt());
}

#[test]
fn pin_questions_show_no_pin_in_debug_output() {
    let mut t = Tab::new();
    drop(t.prompter.pin("login.example.com", 3, PinPurpose::Ceremony));
    let ask = t.asks.try_recv().expect("posted");
    let printed = format!("{ask:?}");
    assert!(printed.contains("login.example.com"), "{printed}");
    assert!(
        !printed.contains("Secret(\"") && !printed.contains("pin:"),
        "{printed}"
    );
}

#[test]
fn the_status_names_the_website_while_a_ceremony_runs_and_clears_after() {
    let mut t = Tab::new();
    let idle = t.summary();

    t.event(RdpEvent::WebAuthnRequested {
        rp_id: "login.example.com".into(),
        kind: OperationKind::GetAssertion,
    });
    assert!(
        t.summary()
            .contains(&strings::rdp_webauthn_status("login.example.com")),
        "{}",
        t.summary()
    );

    let (cancel, _) = counting_cancel();
    t.prompter.touch(
        "login.example.com",
        OperationKind::GetAssertion,
        Instant::now() + Duration::from_secs(30),
        &cancel,
    );
    t.deliver();
    assert!(
        t.summary()
            .contains(&strings::rdp_webauthn_touch_status("login.example.com"))
    );

    t.event(RdpEvent::WebAuthnFinished);
    assert_eq!(t.summary(), idle);
}

fn counting_cancel() -> (CeremonyCancel, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    (
        CeremonyCancel::new(move || {
            seen.fetch_add(1, Ordering::SeqCst);
        }),
        count,
    )
}

#[test]
fn the_touch_dialog_counts_down_and_cancel_stops_the_ceremony_once() {
    let mut t = Tab::new();
    let (cancel, cancelled) = counting_cancel();
    let started = Instant::now();
    t.prompter.touch(
        "login.example.com",
        OperationKind::GetAssertion,
        started + Duration::from_secs(42),
        &cancel,
    );
    // The key repeats its notice; the dialog is not queued twice.
    t.prompter.touch(
        "login.example.com",
        OperationKind::GetAssertion,
        started + Duration::from_secs(42),
        &cancel,
    );
    t.deliver();
    assert!(t.rdp.has_prompt(), "the touch dialog is on screen");
    assert!(t.rdp.has_touch_countdown());
    assert_eq!(cancelled.load(Ordering::SeqCst), 0);

    t.answer(prompt::Message::Cancel);
    assert_eq!(
        cancelled.load(Ordering::SeqCst),
        1,
        "Cancel stops the key wait"
    );
    assert!(!t.rdp.has_prompt(), "one dialog, and it is closed");
    assert!(!t.rdp.has_touch_countdown());
}

#[test]
fn the_touch_dialog_closes_when_the_ceremony_finishes_or_the_tab_closes() {
    let mut t = Tab::new();
    let (cancel, cancelled) = counting_cancel();
    let deadline = Instant::now() + Duration::from_secs(30);

    t.prompter.touch(
        "a.example.com",
        OperationKind::GetAssertion,
        deadline,
        &cancel,
    );
    t.deliver();
    assert!(t.rdp.has_prompt());
    t.prompter.done();
    t.deliver();
    assert!(!t.rdp.has_prompt(), "finishing closes the dialog");

    t.prompter.touch(
        "a.example.com",
        OperationKind::GetAssertion,
        deadline,
        &cancel,
    );
    t.deliver();
    assert!(t.rdp.has_prompt());
    t.rdp.close(t.tab);
    assert!(!t.rdp.has_prompt(), "closing the tab closes the dialog");
    assert_eq!(
        cancelled.load(Ordering::SeqCst),
        0,
        "only the user's Cancel calls the cancel"
    );
}

#[test]
fn the_pin_question_replaces_the_touch_dialog_of_the_chosen_key() {
    let mut t = Tab::new();
    let (cancel, cancelled) = counting_cancel();
    t.prompter.touch(
        "a.example.com",
        OperationKind::GetAssertion,
        Instant::now() + Duration::from_secs(30),
        &cancel,
    );
    t.deliver();
    let _pin = t.prompter.pin("a.example.com", 5, PinPurpose::Ceremony);
    t.deliver();
    assert_eq!(t.rdp.prompts.webauthn_pending(), 1);
    assert!(!t.rdp.has_touch_countdown(), "the PIN question is on top");
    assert_eq!(cancelled.load(Ordering::SeqCst), 0);
}

#[test]
fn the_countdown_rounds_up_and_stops_at_zero() {
    let (cancel, _) = counting_cancel();
    let now = Instant::now();
    let ask = TouchAsk {
        tab: TabId::test(1),
        rp_id: "a.example.com".into(),
        deadline: now + Duration::from_millis(41_200),
        cancel,
    };
    assert_eq!(ask.left(now), Duration::from_secs(42));
    assert_eq!(
        ask.left(now + Duration::from_secs(41)),
        Duration::from_secs(1)
    );
    assert_eq!(ask.left(now + Duration::from_secs(60)), Duration::ZERO);
    assert_eq!(
        strings::rdp_webauthn_touch_countdown(Duration::from_secs(42)),
        "Touch your security key - 0:42 left"
    );
}

#[test]
fn a_site_the_administrator_blocks_is_told_once_and_a_server_that_cannot_be_answered_is_flagged() {
    let mut t = Tab::new();
    let generation = t.rdp.entries[&t.tab].generation;
    let filter = PolicySiteFilter::new(
        SiteAllowlist::parse(&["*.corp.example".to_owned()]).0,
        t.rdp.webauthn_asks.clone(),
        t.tab,
        generation,
    );

    assert!(filter.allows("login.corp.example"));
    assert!(!filter.allows("evil.example"));
    assert!(!filter.allows("evil.example"));
    t.deliver();
    let blocked = strings::rdp_webauthn_site_blocked("evil.example");
    let notices = t.warnings().iter().filter(|w| **w == blocked).count();
    assert_eq!(notices, 1, "{:?}", t.warnings());
    assert!(filter.is_restricting());

    t.event(RdpEvent::WebAuthnUnsupported);
    assert!(
        t.warnings()
            .iter()
            .any(|w| w == strings::RDP_WEBAUTHN_UNSUPPORTED_WARNING)
    );
}

#[test]
fn blocked_sites_are_remembered_once_each_and_only_a_few() {
    let mut status = WebAuthnStatus::default();
    assert!(status.refused("a.example"));
    assert!(!status.refused("a.example"));
    for index in 0..10 {
        status.refused(&format!("site{index}.example"));
    }
    assert_eq!(status.blocked().len(), 5, "a flood of sites stays bounded");
}

#[test]
fn a_policy_change_warns_the_open_tab_that_holds_webauthn() {
    let mut t = Tab::new();
    t.event(RdpEvent::State(TransportState::Connected));
    t.rdp.policy_tightened(&[
        Tightened::RdpWebAuthnSites,
        Tightened::RdpWebAuthnPrompt,
        Tightened::RdpWebAuthn,
    ]);

    let warnings = t.warnings();
    assert!(warnings.contains(&strings::policy_tightened(Tightened::RdpWebAuthnSites)));
    assert!(warnings.contains(&strings::policy_tightened(Tightened::RdpWebAuthn)));
    assert!(
        !warnings.contains(&strings::policy_tightened(Tightened::RdpWebAuthnPrompt)),
        "this session already asks first"
    );
}

#[test]
fn a_tab_without_webauthn_is_not_warned_about_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let folder = tempfile::tempdir().expect("folder");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let target = shared_folder_session(dir.path(), folder.path(), false);
    let tab = start_saved(&mut rdp, &mut windows, target, Some("pw"));
    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::State(TransportState::Connected),
    );

    rdp.policy_tightened(&[Tightened::RdpWebAuthnSites, Tightened::RdpWebAuthn]);
    let (_, warnings) = rdp.status(tab).expect("status");
    assert_eq!(warnings, [strings::RDP_DRIVE_SHARED_WARNING]);
}

fn pin_ask_texts(purpose: PinPurpose) -> (&'static str, String) {
    let mut t = Tab::new();
    drop(t.prompter.pin("login.example.com", 4, purpose));
    let Ok(WebAuthnAsk::Pin(ask)) = t.asks.try_recv() else {
        panic!("a PIN question was posted");
    };
    prompt::pin_texts(&ask, &ask.rp_id)
}

#[test]
fn a_listing_pin_question_names_the_session_and_site_and_what_the_pin_reveals() {
    let (title, text) = pin_ask_texts(PinPurpose::Listing);
    assert_eq!(title, strings::RDP_WEBAUTHN_LISTING_PIN_TITLE);
    assert_eq!(
        text,
        strings::rdp_webauthn_listing_pin_intro("Win", "login.example.com", 4)
    );
    assert!(text.contains("Win") && text.contains("login.example.com"));
    assert!(text.contains("accounts"), "{text}");
}

#[test]
fn a_sign_in_pin_question_keeps_the_sign_in_text() {
    let (title, text) = pin_ask_texts(PinPurpose::Ceremony);
    assert_eq!(title, strings::RDP_WEBAUTHN_PIN_TITLE);
    assert_eq!(
        text,
        strings::rdp_webauthn_pin_intro("login.example.com", 4)
    );
}
