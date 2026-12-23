use transitus_core::model::VncDisplaySettings;
use transitus_rfb::RfbError;
use transitus_rfb::security::{
    MemoryPinStore, NegotiatedSecurity, PinStore, TightAuth, VencryptSubtype,
};
use transitus_rfb::session::{ReconnectPolicy, SessionState};
use transitus_rfb::version::ProtocolVersion;

use transitus_core::model::CredentialRef;

use super::*;
use crate::session_lock::link_fixture::LinkedVault;
use crate::vnc::VncKey;
use crate::vnc::connect::VncTarget;

fn tab() -> (VncTab, tokio::sync::mpsc::UnboundedReceiver<Message>) {
    tab_with_policy(false)
}

fn tab_with_policy(
    forbid_changed_identity_update: bool,
) -> (VncTab, tokio::sync::mpsc::UnboundedReceiver<Message>) {
    let (hub, mut reader) = Hub::new();
    let recipe = Recipe {
        target: VncTarget {
            key: VncKey::Quick {
                host: "kvm.lan".into(),
                port: 5900,
                username: None,
            },
            title: "kvm".into(),
            host: "kvm.lan".into(),
            port: 5900,
            settings: VncDisplaySettings::default(),
            credential: None,
            chain: None,
            tab_title: Default::default(),
            folder: None,
            action_bar: true,
            connect: transitus_core::model::ConnectAttemptsSettings::VNC,
            inherited_login: None,
            one_time: None,
        },
        vault: None,
        sources: crate::session_lock::ExternalSources::default(),
        pins: Arc::new(MemoryPinStore::new()),
        forbid_changed_identity_update,
        chains: None,
        policy: ReconnectPolicy::default(),
        follow: None,
    };
    (VncTab::new(Arc::new(recipe), hub).0, reader.take())
}

fn connected(tab: &mut VncTab, security: NegotiatedSecurity) {
    tab.negotiated(&mut RemoteDisplay::blank(), 0, security);
}

/// A tab whose target signs in with `credential` of `linked`'s vault, to a closed port.
fn tab_reading(
    linked: &LinkedVault,
    credential: CredentialRef,
) -> (VncTab, tokio::sync::mpsc::UnboundedReceiver<Message>) {
    let (tab, rx) = tab();
    let mut recipe = (*tab.recipe).clone();
    recipe.target.host = "127.0.0.1".into();
    recipe.target.port = 1;
    recipe.target.credential = Some(credential);
    recipe.vault = Some(Arc::clone(&linked.vault));
    recipe.sources = linked.sources.clone();
    let (hub, mut reader) = Hub::new();
    drop(rx);
    (VncTab::new(Arc::new(recipe), hub).0, reader.take())
}

#[tokio::test]
async fn a_linked_password_is_read_off_the_ui_thread_before_the_connection_starts() {
    let linked = LinkedVault::new(None, "from the source");
    let elsewhere = linked.fetches_elsewhere();
    let (mut tab, mut hub) = tab_reading(&linked, linked.link);

    tab.start(TabId::test(1));

    assert_eq!(
        linked.fake.fetches(),
        0,
        "start returned before the source was read"
    );
    assert_eq!(tab.state, TabState::Connecting);
    assert!(tab.live.is_none(), "no connection before the password");
    let Some(Message::StoredRead {
        generation, stored, ..
    }) = hub.recv().await
    else {
        panic!("the fetched password comes back");
    };
    assert_eq!(linked.fake.fetches(), 1);
    assert!(
        elsewhere.load(Ordering::SeqCst),
        "fetched off the calling thread"
    );
    assert_eq!(
        stored.password.as_deref().map(Vec::as_slice),
        Some(b"from the source".as_slice())
    );
    tab.stored_read(generation, &stored);
    assert!(tab.live.is_some(), "the connection started with it");
}

#[tokio::test]
async fn a_disconnect_while_the_password_is_read_ends_the_connect() {
    let linked = LinkedVault::new(None, "from the source");
    let (mut tab, mut hub) = tab_reading(&linked, linked.link);

    tab.start(TabId::test(1));
    tab.disconnect();
    let Some(Message::StoredRead {
        generation, stored, ..
    }) = hub.recv().await
    else {
        panic!("the fetched password comes back");
    };
    tab.stored_read(generation, &stored);

    assert!(tab.live.is_none(), "no connection after the disconnect");
    assert!(matches!(tab.state, TabState::Closed { error: None }));
}

#[tokio::test]
async fn cancel_on_the_connecting_card_ends_the_connect_unless_a_run_holds_the_tab() {
    let linked = LinkedVault::new(None, "from the source");
    let (mut tab, mut hub) = tab_reading(&linked, linked.link);
    tab.start(TabId::test(1));
    assert_eq!(tab.state, TabState::Connecting);

    tab.held = true;
    let _ = tab.update(tab.message(Action::Disconnect));
    assert!(!tab.fetching.as_ref().unwrap().load(Ordering::SeqCst));

    tab.held = false;
    let _ = tab.update(tab.message(Action::Disconnect));
    let Some(Message::StoredRead {
        generation, stored, ..
    }) = hub.recv().await
    else {
        panic!("the fetched password comes back");
    };
    tab.stored_read(generation, &stored);
    assert!(tab.live.is_none(), "no connection after the cancel");
    assert!(matches!(tab.state, TabState::Closed { error: None }));
}

#[tokio::test]
async fn a_link_to_a_blocked_source_connects_without_it_and_names_the_policy() {
    let linked = LinkedVault::new(None, "from the source");
    let blocked = linked.blocked_link();
    let (mut tab, _hub) = tab_reading(&linked, blocked);

    tab.start(TabId::test(1));

    assert!(tab.live.is_some(), "nothing to read off the UI thread");
    assert!(
        tab.password_summary()
            .ends_with(strings::CREDENTIAL_SOURCE_BLOCKED),
        "{}",
        tab.password_summary()
    );
    assert_eq!(linked.fake.fetches(), 0);
}

#[test]
fn the_warnings_follow_the_negotiated_security_and_stay_for_the_session() {
    let (mut tab, _hub) = tab();
    assert!(tab.warnings().is_empty(), "nothing before connecting");

    connected(&mut tab, NegotiatedSecurity::VncAuth);
    assert_eq!(
        tab.warnings(),
        vec![
            strings::VNC_WARNING_UNENCRYPTED,
            strings::VNC_WARNING_TUNNEL_HINT,
            strings::VNC_WARNING_LEGACY_CRYPTO
        ]
    );
    // Other traffic and even the end of the connection do not clear them.
    let _ = tab.on_session_event(&mut RemoteDisplay::blank(), 0, SessionEvent::Bell);
    let closed = LinkState::Closed {
        error: Some(RfbFailure::message(FailureKind::Transport, "reset")),
    };
    let _ = tab.on_session_event(&mut RemoteDisplay::blank(), 0, SessionEvent::Link(closed));
    assert_eq!(tab.warnings().len(), 3);

    connected(
        &mut tab,
        NegotiatedSecurity::VeNCrypt(VencryptSubtype::X509Vnc),
    );
    assert!(tab.warnings().is_empty(), "no warning for a TLS session");
    connected(&mut tab, NegotiatedSecurity::Tight(TightAuth::None));
    assert_eq!(tab.warnings().len(), 2);
    // Events of another connection number are ignored.
    let stale = SessionEvent::Link(LinkState::Connecting {
        attempt: 1,
        of: 1,
        last_error: None,
    });
    let _ = tab.on_session_event(&mut RemoteDisplay::blank(), 7, stale);
    assert_eq!(tab.state, TabState::Connected);
}

#[test]
fn the_standing_warnings_are_single_lines() {
    for warning in [
        strings::VNC_WARNING_UNENCRYPTED,
        strings::VNC_WARNING_TUNNEL_HINT,
        strings::VNC_WARNING_LEGACY_CRYPTO,
    ] {
        assert!(!warning.contains('\n'), "{warning}");
        assert!(warning.len() <= 90, "short enough for the bar: {warning}");
    }
}

#[test]
fn the_bar_draws_no_warning_line_but_keeps_the_identity_and_layout_notes() {
    use crate::credential_origin::probe::texts;

    let (mut tab, _hub) = tab();
    connected(&mut tab, NegotiatedSecurity::VncAuth);
    let warnings = tab.warnings();
    assert_eq!(warnings.len(), 3, "the pill still gets every warning");
    tab.identity_note = Some("The server identity changed".to_owned());
    tab.layout_note = Some("The server refused the layout".to_owned());

    let shown = texts(tab.bar(None));

    for warning in warnings {
        assert!(
            !shown.iter().any(|text| text == warning),
            "{warning}: {shown:?}"
        );
    }
    assert!(
        shown.contains(&"The server identity changed".to_owned()),
        "{shown:?}"
    );
    assert!(
        shown.contains(&"The server refused the layout".to_owned()),
        "{shown:?}"
    );
}

fn closed_with(error: &str) -> SessionEvent {
    closed_by(RfbFailure::message(FailureKind::Transport, error))
}

/// The connection closes on `error`, before it ever came up.
fn closed_on(error: &RfbError) -> SessionEvent {
    closed_by(RfbFailure::of(error, false))
}

fn closed_by(failure: RfbFailure) -> SessionEvent {
    SessionEvent::Link(LinkState::Closed {
        error: Some(failure),
    })
}

fn connecting(attempt: u32, of: u32) -> SessionEvent {
    SessionEvent::Link(LinkState::Connecting {
        attempt,
        of,
        last_error: (attempt > 1).then(|| {
            RfbFailure::of(
                &RfbError::Io(std::io::ErrorKind::ConnectionRefused.into()),
                false,
            )
        }),
    })
}

/// A tab showing its connect, each attempt limited to 20 seconds.
fn attempting() -> (VncTab, RemoteDisplay) {
    let (mut tab, _hub) = tab();
    Arc::make_mut(&mut tab.recipe).target.connect =
        transitus_core::model::ConnectAttemptsSettings {
            timeout_secs: 20,
            attempts: 3,
        };
    tab.tab = Some(TabId::test(1));
    (tab, RemoteDisplay::blank())
}

fn clock_label(tab: &VncTab, display: &RemoteDisplay) -> String {
    use crate::widgets::connecting::probe as connecting;

    let shown = connecting::connecting(tab.view(display));
    assert_eq!(shown.len(), 1);
    shown[0].elapsed.clone().expect("a clock")
}

#[test]
fn each_attempt_shows_its_number_against_the_limit_of_one_attempt() {
    let (mut tab, mut display) = attempting();

    for number in 1..=3 {
        let _ = tab.on_session_event(&mut display, 0, connecting(number, 3));
        let label = clock_label(&tab, &display);
        assert!(
            label.starts_with(&format!("Attempt {number} of 3 - ")) && label.ends_with(" / 20s"),
            "{label}"
        );
        assert_eq!(tab.state, TabState::Connecting);
    }
}

#[test]
fn a_single_attempt_shows_the_time_without_attempt_words() {
    let (mut tab, mut display) = attempting();

    let _ = tab.on_session_event(&mut display, 0, connecting(1, 1));

    let label = clock_label(&tab, &display);
    assert!(!label.contains("Attempt"), "{label}");
    assert!(label.ends_with(" / 20s"), "{label}");
}

#[test]
fn the_status_bar_says_the_summary_of_a_lost_link_and_not_the_raw_error() {
    let (mut tab, mut display) = attempting();
    let raw = RfbError::Io(std::io::Error::other("[io @ x.rs:1] os error 10054"));
    let reconnecting = SessionEvent::Link(LinkState::Reconnecting {
        attempt: 1,
        max_attempts: 3,
        delay: std::time::Duration::from_secs(1),
        reason: RfbFailure::of(&raw, true),
    });
    let _ = tab.on_session_event(&mut display, 0, reconnecting);
    let summary = tab.summary();
    assert!(
        summary.contains("Connection lost; reconnect 1 of 3"),
        "{summary}"
    );
    assert!(!summary.contains("os error"), "{summary}");
}

#[test]
fn the_details_hold_the_security_the_identity_and_the_desktop_once_negotiated() {
    use transitus_rfb::security::{
        IdentityKind, NegotiatedSecurity, ServerIdentity, VencryptSubtype,
    };

    let (mut tab, mut display) = attempting();
    let before = tab.details();
    assert_eq!(before.lines_of(strings::SESSION_DETAILS_SECURITY), None);
    assert_eq!(before.lines_of(strings::SESSION_DETAILS_SESSION), None);

    tab.negotiated(
        &mut display,
        0,
        NegotiatedSecurity::VeNCrypt(VencryptSubtype::X509None),
    );
    tab.info.as_mut().expect("info").identity = Some(ServerIdentity {
        kind: IdentityKind::TlsCertificate,
        fingerprint: "AB:CD".into(),
    });
    let details = tab.details();
    let row = strings::session_detail_row;
    assert_eq!(
        details.lines_of(strings::SESSION_DETAILS_SECURITY),
        Some(
            [
                row(
                    strings::SESSION_DETAIL_SECURITY_TYPE,
                    &strings::vnc_negotiated(NegotiatedSecurity::VeNCrypt(
                        VencryptSubtype::X509None
                    ))
                ),
                row(strings::SESSION_DETAIL_PROTECTION, "Encrypted"),
                row(strings::SESSION_DETAIL_IDENTITY_KIND, "TLS certificate"),
                row(strings::SESSION_DETAIL_IDENTITY_FINGERPRINT, "AB:CD"),
            ]
            .as_slice()
        )
    );
    assert_eq!(
        details.lines_of(strings::SESSION_DETAILS_SESSION),
        Some(
            [
                row(strings::SESSION_DETAIL_DESKTOP_SIZE, "8x8"),
                row(strings::SESSION_DETAIL_DESKTOP_NAME, "desk"),
            ]
            .as_slice()
        )
    );
}

#[test]
fn a_later_attempt_says_why_the_one_before_failed_until_the_connection_comes_up() {
    let (mut tab, mut display) = attempting();

    let _ = tab.on_session_event(&mut display, 0, connecting(1, 3));
    assert_eq!(tab.last_attempt_error, None);
    let _ = tab.on_session_event(&mut display, 0, connecting(2, 3));
    assert_eq!(
        tab.last_attempt_error.as_deref(),
        Some("Attempt 1 of 3 failed: Could not connect"),
        "the summary, not the raw error"
    );
    let _ = tab.on_session_event(&mut display, 0, closed_with("refused"));
    assert_eq!(tab.last_attempt_error, None);
}

#[tokio::test(start_paused = true)]
async fn a_connect_that_gave_up_after_several_attempts_leads_with_them_and_keeps_the_whole_error() {
    use crate::widgets::failure_panel::probe as failures;

    let (mut tab, mut display) = attempting();
    for number in 1..=3 {
        let _ = tab.on_session_event(&mut display, 0, connecting(number, 3));
        tokio::time::advance(std::time::Duration::from_secs(22)).await;
    }
    assert!(
        failures::reports(tab.view(&display)).is_empty(),
        "the attempts in between are not failures"
    );

    let timed_out = RfbError::TimedOut(std::time::Duration::from_secs(20));
    let _ = tab.on_session_event(&mut display, 0, closed_on(&timed_out));
    let timed_out = timed_out.to_string();

    let reports = failures::reports(tab.view(&display));
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].reason, FailureReason::TimedOut);
    assert!(
        reports[0]
            .short
            .starts_with("Could not connect after 3 attempts (20s each, "),
        "{}",
        reports[0].short
    );
    assert_eq!(reports[0].detail, timed_out);
}

#[test]
fn a_connect_made_once_reports_only_its_error() {
    use crate::widgets::failure_panel::probe as failures;

    let (mut tab, mut display) = attempting();
    let _ = tab.on_session_event(&mut display, 0, connecting(1, 1));
    let refused = RfbError::Io(std::io::Error::other("[io @ x.rs:1] os error 111"));
    let _ = tab.on_session_event(&mut display, 0, closed_on(&refused));

    let reports = failures::reports(tab.view(&display));
    assert_eq!(reports[0].short, "Could not connect");
    assert_eq!(reports[0].detail, refused.to_string());
}

#[test]
fn a_refused_connect_says_which_port_nothing_answered_on() {
    use crate::widgets::failure_panel::probe as failures;

    let (mut tab, mut display) = attempting();
    let target = &mut Arc::make_mut(&mut tab.recipe).target;
    target.host = "vnc.lan".to_owned();
    target.port = 5901;
    let _ = tab.on_session_event(&mut display, 0, connecting(1, 3));
    let _ = tab.on_session_event(
        &mut display,
        0,
        SessionEvent::ErrorSource {
            io: std::io::ErrorKind::ConnectionRefused,
            at: None,
        },
    );
    let _ = tab.on_session_event(
        &mut display,
        0,
        closed_with("rfb transport I/O error: timed out after 20 s"),
    );

    let reports = failures::reports(tab.view(&display));
    assert!(
        reports[0].short.contains("port 5901 of vnc.lan") && reports[0].short.contains("refused"),
        "the kind decides, not the words: {}",
        reports[0].short
    );
    assert_eq!(
        reports[0].detail,
        "rfb transport I/O error: timed out after 20 s"
    );
}

/// The failure panel text of a tab behind a jump chain whose connect ended with `source`.
fn refused_through_a_jump_host(at: Option<&str>) -> String {
    use crate::widgets::failure_panel::probe as failures;

    let (mut tab, mut display) = attempting();
    let target = &mut Arc::make_mut(&mut tab.recipe).target;
    target.host = "vnc.lan".to_owned();
    target.port = 5901;
    target.chain = Some(transitus_ssh::jump::ProxyChain::direct("vnc.lan", 5901).expect("chain"));
    let _ = tab.on_session_event(&mut display, 0, connecting(1, 3));
    let _ = tab.on_session_event(
        &mut display,
        0,
        SessionEvent::ErrorSource {
            io: std::io::ErrorKind::ConnectionRefused,
            at: at.map(str::to_owned),
        },
    );
    let _ = tab.on_session_event(&mut display, 0, closed_with("connect failed: refused"));
    failures::reports(tab.view(&display))[0].short.clone()
}

#[test]
fn a_refusing_jump_host_is_named_in_the_failure_panel() {
    let short = refused_through_a_jump_host(Some("jump.lan:2222"));
    assert!(
        short.contains("port 2222 of jump.lan") && short.contains("refused"),
        "{short}"
    );
    assert!(
        !short.contains("vnc.lan"),
        "the destination did not refuse: {short}"
    );
}

#[test]
fn an_unnamed_hop_failure_does_not_blame_the_destination() {
    let short = refused_through_a_jump_host(None);
    assert!(!short.contains("vnc.lan"), "{short}");
}

#[test]
fn a_connection_that_was_lost_after_coming_up_does_not_report_the_first_connect() {
    use crate::widgets::failure_panel::probe as failures;

    let (mut tab, mut display) = attempting();
    let _ = tab.on_session_event(&mut display, 0, connecting(1, 3));
    let _ = tab.on_session_event(&mut display, 0, connecting(2, 3));
    connected(&mut tab, NegotiatedSecurity::VncAuth);
    let reset = RfbError::Io(std::io::Error::other("[io @ x.rs:1] os error 104"));
    let lost = SessionEvent::Link(LinkState::Closed {
        error: Some(RfbFailure::of(&reset, true)),
    });
    let _ = tab.on_session_event(&mut display, 0, lost);

    let reports = failures::reports(tab.view(&display));
    assert_eq!(reports[0].reason, FailureReason::ConnectionLost);
    assert_eq!(reports[0].short, "Connection lost");
    assert_eq!(reports[0].detail, reset.to_string());
}

#[test]
fn a_refusal_after_retried_attempts_is_a_refusal_not_a_failed_connect() {
    use crate::widgets::failure_panel::probe as failures;

    let (mut tab, mut display) = attempting();
    let _ = tab.on_session_event(&mut display, 0, connecting(1, 3));
    let _ = tab.on_session_event(&mut display, 0, connecting(2, 3));
    let _ = tab.on_session_event(
        &mut display,
        0,
        closed_on(&RfbError::Authentication("wrong password".into())),
    );

    let reports = failures::reports(tab.view(&display));
    assert_eq!(reports[0].reason, FailureReason::SignInFailed);
    assert!(
        !reports[0].short.contains("attempts"),
        "{}",
        reports[0].short
    );
}

#[test]
fn a_server_that_needs_a_password_wants_it_and_the_typed_one_connects_and_claims_the_keyboard() {
    let (mut tab, _hub) = tab();
    let mut display = RemoteDisplay::blank();
    // No runtime: the first connection fails at once, as a number-1 connection.
    tab.start(TabId::test(1));
    assert_eq!(tab.generation, 1);

    let none = tab.on_session_event(&mut display, 1, closed_on(&RfbError::CredentialsRequired));
    assert_eq!(none.units(), 0, "the tab itself asks nothing");
    assert!(tab.wants_password(), "the dialog asks for it");
    assert!(tab.summary().contains(strings::VNC_NEEDS_PASSWORD));
    assert!(!tab.summary().contains("Failed"), "{}", tab.summary());

    // Any other end of the connection is a failure that names its reason.
    let _ = tab.on_session_event(&mut display, 1, closed_with("reset"));
    assert!(!tab.wants_password());
    assert!(tab.summary().contains("Failed: reset"), "{}", tab.summary());
    let _ = tab.on_session_event(
        &mut display,
        1,
        closed_on(&RfbError::Protocol("[io @ x.rs:1] os error 5".into())),
    );
    assert!(
        tab.summary()
            .contains("Failed: Server sent something unexpected"),
        "{}",
        tab.summary()
    );
    assert!(!tab.summary().contains("os error"), "{}", tab.summary());
    // A refused password is asked for again (no stored one to fall back on).
    let refused = RfbError::Authentication("bad password".into());
    let _ = tab.on_session_event(&mut display, 1, closed_on(&refused));
    assert!(tab.wants_password());

    tab.use_login(None, Zeroizing::new(b"hunter2".to_vec()));
    assert_eq!(tab.generation, 2);
    assert_eq!(tab.spawned_with.as_deref(), Some(&b"hunter2"[..]));
    let stale = SessionEvent::Link(LinkState::Connecting {
        attempt: 1,
        of: 1,
        last_error: None,
    });
    let _ = tab.on_session_event(&mut display, 1, stale);
    assert!(!tab.is_current(1));
    tab.reconnect();
    assert_eq!(tab.generation, 3);
    assert_eq!(
        tab.spawned_with, None,
        "a later reconnect does not reuse the typed password"
    );
    assert!(
        tab.take_keyboard_claim(),
        "the password dialog connected it"
    );
    let _ = tab.on_session_event(&mut display, 3, closed_on(&RfbError::CredentialsRequired));
    assert!(tab.wants_password(), "the dialog asks for it again");

    tab.use_login(None, Zeroizing::new(b"pw".to_vec()));
    let info = SessionInfo {
        name: "desk".into(),
        width: 8,
        height: 8,
        state: SessionState {
            version: ProtocolVersion::Rfb38,
            security_type: 16,
            weak_auth: true,
        },
        security: NegotiatedSecurity::Tight(TightAuth::VncAuth),
        identity: None,
    };
    let generation = tab.generation;
    let _ = tab.on_session_event(&mut display, generation, SessionEvent::Connected(info));
    assert_eq!(tab.state, TabState::Connected);
    assert!(!tab.wants_password());
    assert!(!tab.summary().contains("Failed"), "{}", tab.summary());
    assert_eq!(tab.refusal(), None);
    assert!(tab.take_keyboard_claim(), "typed into the password dialog");
    assert!(!tab.take_keyboard_claim(), "asked once");
}

#[test]
fn a_user_disconnect_wants_no_password_dialog() {
    let (mut tab, _hub) = tab();
    tab.start(TabId::test(1));
    let closed = LinkState::Closed { error: None };
    let _ = tab.on_session_event(&mut RemoteDisplay::blank(), 1, SessionEvent::Link(closed));
    assert!(tab.can_reconnect());
    assert!(!tab.wants_password(), "the user ended it");
}

#[test]
fn the_bars_reconnect_asks_the_app_and_leaves_the_tab_as_it_is() {
    let (mut tab, mut hub) = tab();
    tab.start(TabId::test(1));
    let closed = LinkState::Closed { error: None };
    let _ = tab.on_session_event(&mut RemoteDisplay::blank(), 1, SessionEvent::Link(closed));
    while hub.try_recv().is_ok() {}

    let _ = tab.update(tab.message(Action::Reconnect));
    assert!(tab.can_reconnect(), "the app reconnects, not the tab");
    assert!(
        matches!(hub.try_recv(), Ok(Message::Reconnect { tab }) if tab == TabId::test(1)),
        "the request goes to the app"
    );
}

#[test]
fn the_keyboard_is_claimed_for_a_first_connect_but_not_a_plain_reconnect_or_view_only() {
    let (mut tab, _hub) = tab();
    assert!(!tab.take_keyboard_claim(), "nothing was started");
    tab.start(TabId::test(1));
    assert!(tab.take_keyboard_claim(), "the first connect");

    tab.reconnect();
    assert!(!tab.take_keyboard_claim(), "the bar's Reconnect leaves it");

    let _ = tab.update(tab.message(Action::ViewOnly(true)));
    tab.use_login(None, Zeroizing::new(b"pw".to_vec()));
    assert!(!tab.take_keyboard_claim(), "view-only never types");
}

fn presented(data: &[u8]) -> PresentedIdentity {
    PresentedIdentity {
        host: "kvm.lan".into(),
        port: 5900,
        kind: IdentityKind::TlsCertificate,
        fingerprint: Fingerprint::of(data),
        display_fingerprint: Fingerprint::of(data).to_string(),
        chain_error: Some("UnknownIssuer".into()),
    }
}

#[tokio::test]
async fn the_prompter_hands_the_question_to_the_hub_and_the_answer_reaches_the_connection() {
    let (tab, mut hub) = tab();
    let prompter = TabPrompter {
        hub: tab.hub.clone(),
        tab: TabId::test(1),
        generation: 3,
        unverified_logins: UnverifiedLogins::default(),
    };
    let identity = presented(b"cert");
    let previous = Some(Fingerprint::of(b"old"));
    let asked = identity.clone();
    let answer = tokio::spawn(async move { prompter.confirm_identity(&asked, previous).await });
    let Some(Message::Identity {
        tab: routed_tab,
        generation,
        identity: shown,
        previous: routed,
        reply,
    }) = hub.recv().await
    else {
        panic!("an identity question");
    };
    assert_eq!((routed_tab, generation), (TabId::test(1), 3));
    assert_eq!(*shown, identity);
    assert_eq!(routed, previous, "the previous fingerprint travels with it");
    assert!(reply.send(TrustDecision::AcceptAndStore));
    assert_eq!(answer.await.unwrap(), TrustDecision::AcceptAndStore);

    // A question nobody answers fails closed.
    let prompter = TabPrompter {
        hub: tab.hub.clone(),
        tab: TabId::test(1),
        generation: 3,
        unverified_logins: UnverifiedLogins::default(),
    };
    let answer = tokio::spawn(async move { prompter.confirm_identity(&identity, None).await });
    drop(hub.recv().await);
    assert_eq!(answer.await.unwrap(), TrustDecision::Unavailable);
}

#[tokio::test]
async fn send_for_this_tab_stops_the_unverified_password_question_for_that_server_only() {
    let (tab, mut hub) = tab();
    let prompter = Arc::new(TabPrompter {
        hub: tab.hub.clone(),
        tab: TabId::test(1),
        generation: 3,
        unverified_logins: tab.unverified_logins.clone(),
    });
    let login = |host: &str| UnverifiedLogin {
        host: host.into(),
        port: 5900,
        security_type: 2,
    };
    let ask = |login: UnverifiedLogin| {
        let prompter = prompter.clone();
        tokio::spawn(async move { prompter.confirm_unverified_login(&login).await })
    };
    let answer = |message: Option<Message>, consent: LoginConsent| {
        let Some(Message::UnverifiedLogin {
            tab,
            generation,
            reply,
            ..
        }) = message
        else {
            panic!("an unverified password question");
        };
        assert_eq!((tab, generation), (TabId::test(1), 3));
        assert!(reply.send(consent));
    };

    let once = ask(login("kvm.lan"));
    answer(hub.recv().await, LoginConsent::Once);
    assert!(once.await.unwrap());
    let refused = ask(login("kvm.lan"));
    answer(hub.recv().await, LoginConsent::Refuse);
    assert!(!refused.await.unwrap(), "Send this time is not remembered");

    let remembered = ask(login("kvm.lan"));
    answer(hub.recv().await, LoginConsent::ForTab);
    assert!(remembered.await.unwrap());
    assert!(ask(login("kvm.lan")).await.unwrap(), "not asked again");
    assert!(hub.try_recv().is_err());

    // Another server of the same tab, and a new tab, are asked again.
    let other = ask(login("other.lan"));
    answer(hub.recv().await, LoginConsent::Refuse);
    assert!(!other.await.unwrap());
    let (fresh, _hub) = tab_with_policy(false);
    assert!(!fresh.unverified_logins.allows(&login("kvm.lan")));
}

#[test]
fn the_changed_question_carries_the_display_form_the_old_pin_stored_when_there_is_one() {
    let old = Fingerprint::of(b"old");
    for (stored, expected) in [(Some("12-34"), Some("12-34")), (None, None)] {
        let (tab, _hub) = tab();
        tab.recipe
            .pins
            .pin("kvm.lan", 5900, IdentityKind::TlsCertificate, old, stored)
            .unwrap();
        assert_eq!(
            tab.previous_display(&presented(b"new"), Some(old))
                .as_deref(),
            expected
        );
        // An unknown identity has no previous form even if a stale pin were stored.
        assert_eq!(tab.previous_display(&presented(b"new"), None), None);
    }
    let (tab, _hub) = tab_with_policy(true);
    assert!(tab.forbids_changed_update());
    assert!(!self::tab().0.forbids_changed_update());
}

fn pin_both_kinds(tab: &VncTab) {
    for (kind, data) in [
        (IdentityKind::TlsCertificate, &b"cert"[..]),
        (IdentityKind::Ra2PublicKey, &b"key"[..]),
    ] {
        tab.recipe
            .pins
            .pin("kvm.lan", 5900, kind, Fingerprint::of(data), None)
            .unwrap();
    }
}

#[test]
fn forgetting_clears_both_saved_identities_of_the_tabs_server_only_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let (mut tab, _hub) = tab();
    Arc::make_mut(&mut tab.recipe).pins = Arc::new(crate::vnc::pins::FilePinStore::new(
        crate::vnc::pins::FilePinStore::default_path(dir.path()),
    ));
    pin_both_kinds(&tab);
    let other = Fingerprint::of(b"other");
    tab.recipe
        .pins
        .pin("kvm.lan", 5901, IdentityKind::TlsCertificate, other, None)
        .unwrap();
    connected(&mut tab, NegotiatedSecurity::VncAuth);

    let _ = tab.update(tab.message(Action::ForgetIdentity));

    for kind in [IdentityKind::TlsCertificate, IdentityKind::Ra2PublicKey] {
        assert_eq!(tab.recipe.pins.pinned("kvm.lan", 5900, kind), None);
    }
    assert_eq!(
        tab.recipe
            .pins
            .pinned("kvm.lan", 5901, IdentityKind::TlsCertificate),
        Some(other),
        "another port of the same host stays"
    );
    let note = tab.identity_note.clone().unwrap();
    assert!(
        note.starts_with("Forgot 2 saved identities for kvm.lan:5900"),
        "{note}"
    );
    assert_eq!(tab.state, TabState::Connected, "the open connection stays");
    let _ = tab.bar(None);

    tab.reconnect();
    assert_eq!(
        tab.identity_note, None,
        "a new connection clears the notice"
    );
}

#[test]
fn forgetting_with_nothing_saved_says_so_and_a_failing_store_is_reported() {
    let (mut tab, _hub) = tab();
    let _ = tab.update(tab.message(Action::ForgetIdentity));
    assert_eq!(
        tab.identity_note.as_deref(),
        Some("No saved identity for kvm.lan:5900")
    );

    tab.recipe
        .pins
        .pin(
            "kvm.lan",
            5900,
            IdentityKind::Ra2PublicKey,
            Fingerprint::of(b"key"),
            None,
        )
        .unwrap();
    let _ = tab.update(tab.message(Action::ForgetIdentity));
    let note = tab.identity_note.clone().unwrap();
    assert!(note.starts_with("Forgot 1 saved identity for"), "{note}");

    struct Fixed;
    impl PinStore for Fixed {
        fn pinned(&self, _: &str, _: u16, _: IdentityKind) -> Option<Fingerprint> {
            Some(Fingerprint::of(b"x"))
        }
        fn pinned_display(&self, _: &str, _: u16, _: IdentityKind) -> Option<String> {
            None
        }
        fn pin(
            &self,
            _: &str,
            _: u16,
            _: IdentityKind,
            _: Fingerprint,
            _: Option<&str>,
        ) -> Result<(), String> {
            Ok(())
        }
    }
    Arc::make_mut(&mut tab.recipe).pins = Arc::new(Fixed);
    let _ = tab.update(tab.message(Action::ForgetIdentity));
    let note = tab.identity_note.clone().unwrap();
    assert!(
        note.starts_with("Could not forget the saved identity for kvm.lan:5900"),
        "{note}"
    );
    assert!(note.contains("cannot forget"), "{note}");
}

#[test]
fn view_only_follows_the_toggle_and_a_tab_without_a_connection_sends_nothing() {
    let (mut tab, _hub) = tab();
    assert!(
        !tab.view_only,
        "interactive unless the session says otherwise"
    );
    let _ = tab.update(tab.message(Action::ViewOnly(true)));
    assert!(tab.view_only);
    assert!(!Chrome::sends_keys(&tab));
    tab.send_input(vec![transitus_display::RemoteInputEvent::PointerMove {
        x: 1,
        y: 1,
    }]);
    assert_eq!(tab.state, TabState::Idle);
}

#[test]
fn typed_keys_go_only_to_a_connected_interactive_tab() {
    let strokes = KeyStrokes::from_pieces(&[transitus_core::button_bar::Piece::Text("x".into())]);
    let (mut tab, _hub) = tab();

    for state in [
        TabState::Idle,
        TabState::Connecting,
        TabState::Reconnecting {
            attempt: 1,
            max_attempts: 3,
            reason: RfbFailure::message(FailureKind::Transport, ""),
        },
        TabState::Closed { error: None },
    ] {
        tab.state = state;
        assert_eq!(tab.refusal(), Some(Refusal::NotConnected));
        assert_eq!(tab.type_keys(&strokes), Err(Refusal::NotConnected));
    }

    tab.state = TabState::Connected;
    assert_eq!(tab.refusal(), None);
    tab.set_asking(true);
    assert_eq!(
        tab.refusal(),
        Some(Refusal::NotConnected),
        "a tab asking about a server identity takes no keys"
    );
    tab.set_asking(false);
    tab.view_only = true;
    assert_eq!(tab.refusal(), Some(Refusal::ViewOnly));
    assert_eq!(tab.type_keys(&strokes), Err(Refusal::ViewOnly));
    tab.state = TabState::Connecting;
    assert_eq!(
        tab.refusal(),
        Some(Refusal::NotConnected),
        "a tab that is not connected is refused first"
    );
}

use iced::keyboard::key::Named;

use crate::dialogs::keys::harness::Ui;

/// The answers the question published, as the names their actions debug-print to.
fn answers(messages: &[TabMessage]) -> Vec<String> {
    messages.iter().map(|m| format!("{:?}", m.action)).collect()
}

#[test]
fn the_connect_clock_pauses_while_a_question_waits_and_a_failure_shows_the_panel() {
    use crate::widgets::connecting::probe as connecting;
    use crate::widgets::failure_panel::probe as failures;
    use transitus_rfb::session::DEFAULT_CONNECT_TIMEOUT;

    let (mut tab, _hub) = tab();
    tab.tab = Some(TabId::test(1));
    let mut display = RemoteDisplay::blank();
    tab.state = TabState::Connecting;
    tab.clock = Some(ConnectClock::start(
        Instant::now(),
        Some(DEFAULT_CONNECT_TIMEOUT),
    ));
    let shown = connecting::connecting(tab.view(&display));
    assert_eq!(shown.len(), 1);
    assert!(
        shown[0]
            .elapsed
            .as_deref()
            .is_some_and(|label| label.ends_with(" / 30s"))
    );

    let paused = |tab: &VncTab| tab.clock.as_ref().is_some_and(|clock| clock.is_paused());
    tab.set_asking(true);
    assert!(paused(&tab), "the question waits on the user");
    assert_eq!(
        connecting::connecting(tab.view(&display)).len(),
        1,
        "the question is a dialog over the window: the tab keeps its body"
    );
    tab.set_asking(false);
    assert!(!paused(&tab), "answered");

    let timed_out = RfbError::TimedOut(DEFAULT_CONNECT_TIMEOUT);
    let _ = tab.on_session_event(&mut display, 0, closed_on(&timed_out));
    let timed_out = timed_out.to_string();
    assert!(tab.clock.is_none());
    let reports = failures::reports(tab.view(&display));
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].reason, FailureReason::TimedOut);
    assert_eq!(reports[0].detail, timed_out);
    assert!(
        !tab.signal().expect("tracked").prompting,
        "a failure is not a question, even with no stored password"
    );

    // A password the server needs is a question: while its dialog waits the tab shows no
    // failure; cancelled, the failure stays with Retry.
    let _ = tab.on_session_event(&mut display, 0, closed_on(&RfbError::CredentialsRequired));
    assert!(tab.wants_password());
    tab.set_asking(true);
    assert!(failures::reports(tab.view(&display)).is_empty());
    assert!(tab.signal().expect("tracked").prompting);
    tab.set_asking(false);
    let reports = failures::reports(tab.view(&display));
    assert_eq!(reports.len(), 1, "cancelled: the failure panel and Retry");
    assert_eq!(reports[0].reason, FailureReason::SignInFailed);
    assert!(!tab.signal().expect("tracked").prompting);
}

#[test]
fn the_tab_signal_follows_the_link_and_waits_while_a_question_is_open() {
    let (mut tab, _hub) = tab();
    let signal = |tab: &VncTab| tab.signal().expect("the chrome tracks its session");
    assert_eq!(signal(&tab), TabSignal::default(), "not started");

    let _ = tab.on_session_event(
        &mut RemoteDisplay::blank(),
        0,
        SessionEvent::Link(LinkState::Connecting {
            attempt: 1,
            of: 1,
            last_error: None,
        }),
    );
    tab.set_asking(true);
    assert_eq!(
        signal(&tab),
        TabSignal {
            connection: ConnState::Connecting,
            prompting: true,
        }
    );

    tab.set_asking(false);
    assert!(!signal(&tab).prompting, "answered");

    connected(&mut tab, NegotiatedSecurity::VncAuth);
    assert_eq!(signal(&tab).connection, ConnState::Live);

    let closed = LinkState::Closed { error: None };
    let _ = tab.on_session_event(&mut RemoteDisplay::blank(), 0, SessionEvent::Link(closed));
    assert_eq!(
        signal(&tab),
        TabSignal {
            connection: ConnState::Down,
            prompting: false,
        },
        "a tab the user disconnected asks nothing"
    );
}

/// Tabs to every control of the bar and presses Enter on it; the actions that published.
fn press_every_bar_button(tab: &VncTab, keyboard: Option<bool>) -> Vec<String> {
    let mut ui = Ui::new(tab.bar(keyboard));
    let count = ui.focusables().len();
    let mut pressed = Vec::new();
    for _ in 0..count {
        ui.tab();
        pressed.extend(answers(&ui.tap(Named::Enter)));
    }
    pressed
}

/// The bar's buttons take focus and answer Enter, so a keyboard-only user can switch view
/// only and split the screens; neither a closed nor a connected tab has a Reconnect or
/// Disconnect button (the tab menu and the chords reconnect and close it).
#[test]
fn every_bar_button_is_reached_by_tab_and_pressed_by_enter() {
    let (mut tab, _hub) = tab();
    assert_eq!(
        press_every_bar_button(&tab, None),
        ["ForgetIdentity", "ViewOnly(true)"],
        "a closed tab has no Reconnect button"
    );
    assert!(
        !crate::credential_origin::probe::texts(tab.bar(None))
            .iter()
            .any(|text| text.contains("Reconnect")),
        "a closed tab's bar has no Reconnect"
    );

    connected(&mut tab, NegotiatedSecurity::VncAuth);
    let pressed = press_every_bar_button(&tab, Some(false));
    assert_eq!(pressed.len(), 3, "{pressed:?}");
    assert!(pressed[0].starts_with("Monitors("), "{pressed:?}");
    assert_eq!(pressed[1..], ["ForgetIdentity", "ViewOnly(true)"]);
    assert!(
        !crate::credential_origin::probe::texts(tab.bar(None))
            .iter()
            .any(|text| text.contains("Disconnect")),
        "a connected tab's bar has no Disconnect"
    );
}

/// The keyboard cue pill sits in the summary row, so the bar is one line shorter than two.
#[test]
fn the_keyboard_cue_pill_adds_no_height_to_the_bar() {
    use crate::dialogs::keys::harness::natural_height;

    let (mut tab, _hub) = tab();
    connected(&mut tab, NegotiatedSecurity::VncAuth);
    let bare = natural_height(tab.bar(None));
    for captured in [false, true] {
        let cued = natural_height(tab.bar(Some(captured)));
        assert!(
            (cued - bare).abs() < 0.01,
            "captured {captured}: {cued} with the pill, {bare} without"
        );
    }
}

/// The bar says whether the display holds the keyboard while the display is the tab
/// body, and says nothing where the display is not on screen.
#[test]
fn the_bar_shows_whether_the_display_holds_the_keyboard_only_while_it_shows_the_display() {
    let (mut tab, _hub) = tab();
    let mut display = RemoteDisplay::blank();
    assert_eq!(tab.keyboard_cue(&display), None, "not connected yet");

    connected(&mut tab, NegotiatedSecurity::VncAuth);
    assert_eq!(tab.keyboard_cue(&display), Some(false));
    let _ = display.update(display.claim_message(transitus_display::Modifiers::default()));
    assert_eq!(tab.keyboard_cue(&display), Some(true), "captured");
    let _ = display.release_keyboard();
    assert_eq!(tab.keyboard_cue(&display), Some(false), "released");

    drop(tab.view(&display));

    tab.set_asking(true);
    assert_eq!(
        tab.keyboard_cue(&display),
        Some(false),
        "a question is a dialog over the window, the display stays the body"
    );
    tab.set_asking(false);
    tab.split_shown = Some((SplitSource::ServerReported, 2));
    assert_eq!(
        tab.keyboard_cue(&display),
        None,
        "the screens are in their own windows"
    );
}

#[tokio::test]
async fn a_saved_credential_chosen_at_the_dialog_that_is_not_a_password_fails_the_connect() {
    let dir = tempfile::tempdir().expect("vault folder");
    let kek = transitus_vault::MasterPasswordKek::for_tests(transitus_core::logging::Secret::new(
        "pw".to_owned(),
    ))
    .expect("kek");
    let mut vault = transitus_vault::Vault::create(dir.path(), &kek).expect("vault");
    let key =
        transitus_vault::VaultEntry::new(transitus_vault::EntryKind::KeyFileRef("/keys/id".into()));
    let password = transitus_vault::VaultEntry::new(transitus_vault::EntryKind::Password(
        transitus_core::logging::Secret::new("hunter2".to_owned()),
    ));
    vault.put_entry(&key).expect("credential");
    vault.put_entry(&password).expect("credential");
    let (tab, _hub) = tab();
    let mut recipe = (*tab.recipe).clone();
    recipe.target.host = "127.0.0.1".into();
    recipe.target.port = 1;
    recipe.vault = Some(Arc::new(std::sync::Mutex::new(vault)));
    let (hub, _reader) = Hub::new();
    let (mut tab, _display) = VncTab::new(Arc::new(recipe), hub);
    tab.tab = Some(TabId::test(1));

    tab.use_saved(key.id);

    assert!(!tab.wants_password(), "the dialog does not ask again");
    assert!(
        tab.summary().contains(strings::VNC_CREDENTIAL_NOT_PASSWORD),
        "{}",
        tab.summary()
    );
    assert!(tab.live.is_none(), "nothing was sent to the server");

    tab.use_saved(password.id);
    assert!(tab.live.is_some(), "a password connects");
    assert_eq!(tab.recipe.target.credential, Some(password.id));
}
