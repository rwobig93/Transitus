//! RDP tabs behind an RD Gateway: each credential choice signs in to the gateway with the right
//! account, a gateway refusal asks for the gateway account, the gateway has its own trust and
//! limits, and reconnects keep going through an unchanged gateway only.

use std::time::Duration;

use iced::futures::FutureExt as _;
use tokio::net::TcpListener;
use transitus_core::model::{GatewayCredential, RdpGateway, RdpGatewayChoice};
use transitus_rdp::{
    CertificateInfo, ConnectionInfo, Fingerprint, GatewayEndpoint, GatewayLimits, MemoryPinStore,
    Refreshed, RetryRefresh as _, TrustProblem,
};

use super::*;
use crate::rdp_session::gateway::{GatewayAccount, GatewayLeg, GatewayTarget};

/// `base` through a gateway on a closed loopback port that signs in with `credential`.
fn through_gateway(base: RdpTarget, credential: GatewayCredential) -> RdpTarget {
    RdpTarget {
        gateway: Some(GatewayTarget {
            endpoint: GatewayEndpoint::new("127.0.0.1", Some(1)).expect("endpoint"),
            credential,
            usage: Default::default(),
            transport: Default::default(),
            inherited: None,
        }),
        ..base
    }
}

/// The gateway account tab `tab` waits to start with: account and password.
fn waiting_gateway(rdp: &RdpSessions, tab: TabId) -> (String, String) {
    let account = rdp.entries[&tab]
        .gateway_account
        .as_ref()
        .expect("a gateway account");
    (account.account().to_owned(), account.password().to_owned())
}

/// A vault entry for the gateway with `user` and `password`.
fn gateway_entry(fixture: &VaultFixture, user: &str, password: &str) -> CredentialRef {
    let entry = transitus_vault::VaultEntry::new(EntryKind::Password(Secret::new(password.into())))
        .with_username(user)
        .expect("a valid username");
    fixture
        .vault
        .lock()
        .expect("vault")
        .put_entry(&entry)
        .expect("store the credential");
    entry.id
}

fn gateway_ask(rdp: &RdpSessions) -> Option<&prompt::GatewayAsk> {
    rdp.prompts
        .account_request()
        .expect("the account dialog")
        .gateway
        .as_ref()
}

fn type_in(rdp: &mut RdpSessions, windows: &mut WindowModes, messages: Vec<prompt::Message>) {
    for message in messages {
        let _ = rdp.update(Message::Prompt(message), windows);
    }
}

#[test]
fn same_as_the_session_signs_in_to_the_gateway_with_the_one_dialog_answer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let target = through_gateway(
        local(target(RdpSecurity::Nla)),
        GatewayCredential::SameAsSession,
    );

    // `connect` types alice and pw once; the dialog closes without asking for a gateway.
    let tab = connect(&mut rdp, &mut windows, target);

    assert_eq!(waiting_gateway(&rdp, tab), ("alice".into(), "pw".into()));
    report_size(&mut rdp, &mut windows, tab);
    assert!(rdp.entries[&tab].session.is_some(), "the session started");
    assert!(
        rdp.entries[&tab].gateway_account.is_none(),
        "the account went into the session's gateway leg"
    );
    let (summary, _) = rdp.status(tab).expect("status");
    assert!(
        summary.contains("via RD Gateway 127.0.0.1:1 -> 127.0.0.1:1"),
        "{summary}"
    );
}

#[test]
fn a_gateway_vault_entry_signs_in_to_the_gateway_and_never_the_sessions_credential() {
    let fixture = VaultFixture::new();
    let gateway = gateway_entry(&fixture, "gw-user", "gw-pass");
    let mut rdp = fixture.sessions();
    let mut windows = windows();
    let base = with_credential(&local(target(RdpSecurity::Nla)), Some(fixture.named));

    connect_with(
        &mut rdp,
        &mut windows,
        through_gateway(base, GatewayCredential::Use(gateway)),
        false,
    );

    assert!(!rdp.has_prompt(), "both accounts come from the vault");
    let tab = first_tab(&windows);
    let waiting = rdp.entries[&tab].waiting.as_ref().expect("waiting");
    assert_eq!(waiting.username(), "alice", "the server's account");
    assert_eq!(
        waiting_gateway(&rdp, tab),
        ("gw-user".into(), "gw-pass".into())
    );
}

#[test]
fn ask_or_an_unusable_vault_entry_asks_for_the_gateway_account_apart_from_the_servers() {
    let fixture = VaultFixture::new();
    let mut rdp = fixture.sessions();
    let mut windows = windows();
    let base = with_credential(&local(target(RdpSecurity::Nla)), Some(fixture.named));

    connect_with(
        &mut rdp,
        &mut windows,
        through_gateway(base.clone(), GatewayCredential::Ask),
        false,
    );
    assert!(gateway_ask(&rdp).is_some(), "ask asks");
    assert!(
        !asks_for_password(&rdp),
        "the server's comes from the vault"
    );
    type_in(
        &mut rdp,
        &mut windows,
        vec![
            prompt::Message::GatewayUsername("gw-typed".into()),
            prompt::Message::GatewayPassword("typed-pass".into()),
            prompt::Message::Submit,
        ],
    );
    assert!(!rdp.has_prompt());
    let tab = first_tab(&windows);
    assert_eq!(
        waiting_gateway(&rdp, tab),
        ("gw-typed".into(), "typed-pass".into())
    );
    assert_eq!(
        rdp.entries[&tab]
            .waiting
            .as_ref()
            .expect("waiting")
            .username(),
        "alice"
    );

    // A missing entry and an entry without a user name cannot sign in to the gateway; the
    // gateway user name typed this run starts the field.
    for entry in [CredentialRef::random(), fixture.bare] {
        connect_with(
            &mut rdp,
            &mut windows,
            through_gateway(base.clone(), GatewayCredential::Use(entry)),
            false,
        );
        let asked = gateway_ask(&rdp).expect("the gateway account is asked");
        assert_eq!(asked.endpoint, "127.0.0.1:1");
        assert_eq!(asked.username, "gw-typed", "{entry:?}");
        let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), &mut windows);
    }
}

/// A saved session on a closed loopback port, signing in with `credential` behind a gateway
/// there that uses the session's account.
fn saved_gateway_session(dir: &Path, credential: Option<CredentialRef>) -> Session {
    let mut session = saved(rdp(RdpSecurity::Nla, None));
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.host = "127.0.0.1".into();
        config.port = Some(1);
        config.credential = credential.map(Into::into);
        config.gateway = Some(RdpGatewayChoice::Via(RdpGateway {
            host: "127.0.0.1".into(),
            port: Some(1),
            credential: GatewayCredential::SameAsSession,
            usage: Default::default(),
            transport: Default::default(),
        }));
    }
    TypedStore::<Session>::open(dir, STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("save");
    session
}

#[test]
fn a_gateway_refusal_asks_for_the_gateway_account_and_a_server_refusal_for_the_password() {
    let fixture = VaultFixture::new();
    let mut rdp = fixture.sessions();
    let mut windows = windows();
    let session = saved_gateway_session(fixture.dir.path(), Some(fixture.named));
    let target = resolve(&session, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable");
    connect_with(&mut rdp, &mut windows, target, false);
    assert!(!rdp.has_prompt(), "the vault answers both");
    let tab = first_tab(&windows);
    report_size(&mut rdp, &mut windows, tab);

    send(&mut rdp, &mut windows, tab, RdpEvent::GatewaySignInRefused);
    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::Error("the RD Gateway refused the sign-in: 127.0.0.1:1 answered HTTP 401".into()),
    );
    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::State(TransportState::Failed(ErrorKind::Auth)),
    );
    let entry = &rdp.entries[&tab];
    assert!(entry.gateway_refused);
    assert!(!entry.auth_failed, "the server's account was not refused");
    assert_eq!(
        body_of(&mut windows, tab).expect("body").hint(),
        Some(strings::RDP_TAB_HINT_GATEWAY_CREDENTIALS)
    );

    for action in [TabAction::Retry, TabAction::EditCredentials] {
        let _ = rdp.update(Message::Tab(tab, action), &mut windows);
        let asked = gateway_ask(&rdp).expect("the gateway account is asked again");
        assert_eq!(asked.username, "alice", "{action:?}: the account it used");
        assert!(!asks_for_password(&rdp), "{action:?}: not the server's");
        let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), &mut windows);
    }

    let entry = rdp.entries.get_mut(&tab).expect("entry");
    entry.gateway_refused = false;
    entry.auth_failed = true;
    let _ = rdp.update(Message::Tab(tab, TabAction::Retry), &mut windows);
    assert!(asks_for_password(&rdp), "the server refused its password");
    assert!(gateway_ask(&rdp).is_none(), "the gateway is not asked");
}

/// The gateway refuses the sign-in of `tab`'s current session.
fn refuse_gateway(rdp: &mut RdpSessions, windows: &mut WindowModes, tab: TabId) {
    let generation = rdp.entries[&tab].generation;
    for event in [
        RdpEvent::GatewaySignInRefused,
        RdpEvent::State(TransportState::Failed(ErrorKind::Auth)),
    ] {
        let _ = rdp.update(
            Message::Event {
                tab,
                generation,
                event,
            },
            windows,
        );
    }
    assert!(rdp.entries[&tab].gateway_refused);
}

fn press(rdp: &mut RdpSessions, windows: &mut WindowModes, tab: TabId, action: TabAction) {
    let effects = rdp.update(Message::Tab(tab, action), windows);
    settle(rdp, windows, effects);
}

#[test]
fn a_retry_after_a_gateway_refusal_signs_in_with_an_edited_gateway_credential() {
    let fixture = VaultFixture::new();
    let mut rdp = fixture.sessions();
    let mut windows = windows();
    let account = gateway_entry(&fixture, "gw", "gpw");
    let mut session = saved_gateway_session(fixture.dir.path(), Some(fixture.named));
    if let ProtocolConfig::Rdp(config) = &mut session.protocol
        && let Some(RdpGatewayChoice::Via(gateway)) = &mut config.gateway
    {
        gateway.credential = GatewayCredential::Use(account);
    }
    TypedStore::<Session>::open(fixture.dir.path(), STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("save");
    let target = resolve(&session, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable");
    connect_with(&mut rdp, &mut windows, target, false);
    assert!(!rdp.has_prompt(), "the vault answers both");
    let tab = first_tab(&windows);
    report_size(&mut rdp, &mut windows, tab);
    refuse_gateway(&mut rdp, &mut windows, tab);

    press(&mut rdp, &mut windows, tab, TabAction::Retry);
    let asked = gateway_ask(&rdp).expect("the refused gateway account is asked for");
    assert_eq!(asked.username, "gw");
    assert!(!asks_for_password(&rdp), "not the server's");
    let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), &mut windows);

    edit_credential(&fixture, account, "gw2", "gpw2");
    press(&mut rdp, &mut windows, tab, TabAction::EditCredentials);
    assert!(gateway_ask(&rdp).is_some(), "Edit credentials always asks");
    let _ = rdp.update(Message::Prompt(prompt::Message::Cancel), &mut windows);

    press(&mut rdp, &mut windows, tab, TabAction::Retry);
    assert!(
        !rdp.has_prompt(),
        "the edited gateway account connects at once"
    );
    let entry = &rdp.entries[&tab];
    assert_eq!(entry.generation, 2);
    assert_eq!(entry.gateway_sign_in.current, Some(print("gw2", "gpw2")));
    assert_eq!(entry.server_sign_in.current, Some(print("alice", "pw")));

    // Refused too: the first gateway account is not sent again either.
    refuse_gateway(&mut rdp, &mut windows, tab);
    edit_credential(&fixture, account, "gw", "gpw");
    press(&mut rdp, &mut windows, tab, TabAction::Retry);
    assert!(gateway_ask(&rdp).is_some(), "refused before");
}

#[test]
fn a_gateway_signing_in_with_the_session_account_follows_an_edit_of_that_account() {
    let fixture = VaultFixture::new();
    let mut rdp = fixture.sessions();
    let mut windows = windows();
    let session = saved_gateway_session(fixture.dir.path(), Some(fixture.named));
    let target = resolve(&session, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable");
    connect_with(&mut rdp, &mut windows, target, false);
    let tab = first_tab(&windows);
    report_size(&mut rdp, &mut windows, tab);
    refuse_gateway(&mut rdp, &mut windows, tab);

    edit_credential(&fixture, fixture.named, "bob", "pw2");
    press(&mut rdp, &mut windows, tab, TabAction::Retry);

    assert!(!rdp.has_prompt(), "the edited account connects at once");
    let entry = &rdp.entries[&tab];
    assert_eq!(entry.generation, 2);
    assert_eq!(entry.gateway_sign_in.current, Some(print("bob", "pw2")));
    assert_eq!(entry.server_sign_in.current, Some(print("bob", "pw2")));
}

#[test]
fn what_the_gateway_turned_off_stays_off_with_a_warning_each() {
    let dir = tempfile::tempdir().expect("tempdir");
    let folder = tempfile::tempdir().expect("folder");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let target = through_gateway(
        shared_folder_session(dir.path(), folder.path(), false),
        GatewayCredential::SameAsSession,
    );
    let tab = start_saved(&mut rdp, &mut windows, target.clone(), Some("pw"));
    let (_, warnings) = rdp.status(tab).expect("status");
    assert_eq!(warnings, [strings::RDP_DRIVE_SHARED_WARNING]);

    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::Connected(ConnectionInfo {
            security: RdpSecurity::Nla,
            certificate: Fingerprint::of(b"server"),
            endpoint: target.endpoint(),
            gateway_limits: Some(GatewayLimits {
                clipboard_off: true,
                drive_off: true,
                ..GatewayLimits::default()
            }),
            graphics_pipeline_failed: None,
        }),
    );

    let (_, warnings) = rdp.status(tab).expect("status");
    assert_eq!(
        warnings,
        [
            strings::RDP_GATEWAY_CLIPBOARD_OFF_WARNING,
            strings::RDP_GATEWAY_DRIVE_OFF_WARNING
        ],
        "the folder is no longer shared"
    );
    let channels = &rdp.entries[&tab].channels;
    assert!(!channels.shares_drive());
    assert!(!channels.uses(Tightened::RdpClipboard));
}

#[tokio::test]
async fn gateway_certificates_are_pinned_in_their_own_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let untrusted = UntrustedCertificate {
        info: CertificateInfo {
            endpoint: "gw.example.com:443".into(),
            fingerprint: Fingerprint::of(b"gateway"),
            subject: "CN=gw".into(),
            issuer: "CN=corp".into(),
            not_after: "2030".into(),
        },
        problem: TrustProblem::Unknown {
            reason: "unknown issuer".into(),
        },
        role: CertificateRole::Gateway,
    };

    rdp.gateway_trust
        .as_ref()
        .expect("a gateway trust")
        .decide(&untrusted, TrustDecision::AcceptAndStore)
        .await
        .expect("pinned");

    let rdp_dir = dir.path().join("rdp");
    let pins = std::fs::read_to_string(rdp_dir.join("gateway-certificates")).expect("pins");
    assert!(pins.contains("gw.example.com:443"), "{pins}");
    assert!(
        std::fs::read_to_string(rdp_dir.join("certificates"))
            .map_or(true, |servers| !servers.contains("gw.example.com")),
        "never a server pin"
    );
}

#[test]
fn a_gateway_certificate_question_names_the_gateways_inherited_sign_in() {
    let (asks, mut questions) = mpsc::unbounded_channel();
    let prompter = AppPrompter {
        asks,
        tab: TabId::test(1),
        sign_in: Some("server note".into()),
        gateway_sign_in: Some("gateway note".into()),
    };
    let certificate = |role| UntrustedCertificate {
        info: CertificateInfo {
            endpoint: "gw:443".into(),
            fingerprint: Fingerprint::of(b"gw"),
            subject: String::new(),
            issuer: String::new(),
            not_after: String::new(),
        },
        problem: TrustProblem::Unknown {
            reason: "self-signed".into(),
        },
        role,
    };
    for (role, note) in [
        (CertificateRole::Gateway, "gateway note"),
        (CertificateRole::Server, "server note"),
    ] {
        drop(prompter.ask(certificate(role)));
        let asked = questions.try_recv().expect("a question");
        assert_eq!(asked.sign_in.as_deref(), Some(note), "{role:?}");
    }
}

#[test]
fn a_reconnect_keeps_an_unchanged_gateway_and_stops_on_any_gateway_edit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let mut session = saved_gateway_session(dir.path(), None);
    let store = TypedStore::<Session>::open(dir.path(), STORE_BACKUPS).expect("store");
    let target = resolve(&session, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable");
    let tab = connect(&mut rdp, &mut windows, target);
    let gateway_leg = Arc::new(GatewayLeg::new(
        rdp.gateway_trust.clone().expect("a gateway trust"),
        GatewayAccount::new("alice", Secret::new("pw".into())),
        "client".into(),
    ));
    let hook = |rdp: &mut RdpSessions| {
        rdp.saved_retry(tab, RdpChannelSettings::default())
            .expect("a saved tab")
            .with_gateway(Some(gateway_leg.clone()))
    };
    let mut edit = |change: &dyn Fn(&mut RdpGateway)| {
        if let ProtocolConfig::Rdp(config) = &mut session.protocol
            && let Some(RdpGatewayChoice::Via(gateway)) = &mut config.gateway
        {
            change(gateway);
        }
        store.save(&session).expect("edit");
    };

    let mut unchanged = hook(&mut rdp);
    assert!(matches!(unchanged.refresh(), Refreshed::Keep));

    edit(&|gateway| gateway.port = Some(2));
    let mut moved = hook(&mut rdp);
    assert!(
        matches!(moved.refresh(), Refreshed::Stop(reason) if reason == strings::RDP_RETRY_STOP_GATEWAY),
        "another gateway port"
    );
    edit(&|gateway| {
        gateway.port = Some(1);
        gateway.credential = GatewayCredential::Ask;
    });
    let mut asked = hook(&mut rdp);
    assert!(
        matches!(asked.refresh(), Refreshed::Stop(reason) if reason == strings::RDP_RETRY_STOP_GATEWAY),
        "another way to sign in to it"
    );
    edit(&|gateway| {
        gateway.credential = GatewayCredential::SameAsSession;
        gateway.transport = transitus_core::model::RdpGatewayTransport::RpcOverHttp;
    });
    let mut legacy = hook(&mut rdp);
    assert!(
        matches!(legacy.refresh(), Refreshed::Stop(reason) if reason == strings::RDP_RETRY_STOP_GATEWAY),
        "another transport"
    );
}

#[test]
fn a_reconnect_after_the_gateway_was_removed_stops_instead_of_going_direct() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let mut session = saved_gateway_session(dir.path(), None);
    let target = resolve(&session, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable");
    let tab = connect(&mut rdp, &mut windows, target);
    let mut hook = rdp
        .saved_retry(tab, RdpChannelSettings::default())
        .expect("a saved tab");

    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.gateway = Some(RdpGatewayChoice::None);
        config.connect_attempts = Some(7);
    }
    TypedStore::<Session>::open(dir.path(), STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("edit");

    assert!(
        matches!(hook.refresh(), Refreshed::Stop(reason) if reason == strings::RDP_RETRY_STOP_GATEWAY)
    );
}

#[test]
fn an_unchanged_gateway_follows_other_edits_through_the_gateway_leg() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let mut session = saved_gateway_session(dir.path(), None);
    let target = resolve(&session, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable");
    let tab = connect(&mut rdp, &mut windows, target);
    let base = rdp
        .saved_retry(tab, RdpChannelSettings::default())
        .expect("a saved tab");
    let leg = Arc::new(GatewayLeg::new(
        rdp.gateway_trust.clone().expect("a gateway trust"),
        GatewayAccount::new("alice", Secret::new("pw".into())),
        "client".into(),
    ));

    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.connect_attempts = Some(7);
    }
    TypedStore::<Session>::open(dir.path(), STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("edit");

    let mut without_leg = rdp
        .saved_retry(tab, RdpChannelSettings::default())
        .expect("a saved tab");
    assert!(
        matches!(without_leg.refresh(), Refreshed::Stop(_)),
        "no leg, no dial: never a direct connection"
    );
    let mut hook = base.with_gateway(Some(leg));
    let Refreshed::Update(next) = hook.refresh() else {
        panic!("the reconnect count applies");
    };
    assert_eq!(next.connect.attempts(), 7);
}

#[tokio::test]
async fn the_gateway_dialer_reaches_the_gateway_and_never_the_server() {
    let gateway = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let server = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let gateway_port = gateway.local_addr().expect("address").port();
    let server_port = server.local_addr().expect("address").port();
    let dialled_gateway = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let count = dialled_gateway.clone();
    let accepted = tokio::spawn(async move {
        while let Ok((stream, _)) = gateway.accept().await {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            drop(stream);
        }
    });
    let target = RdpTarget {
        host: "127.0.0.1".into(),
        port: server_port,
        gateway: Some(GatewayTarget {
            endpoint: GatewayEndpoint::new("127.0.0.1", Some(gateway_port)).expect("endpoint"),
            credential: GatewayCredential::SameAsSession,
            usage: Default::default(),
            transport: Default::default(),
            inherited: None,
        }),
        ..target(RdpSecurity::Nla)
    };
    let leg = GatewayLeg::new(
        Arc::new(CertificateTrust::pins_only(Arc::new(
            MemoryPinStore::default(),
        ))),
        GatewayAccount::new("alice", Secret::new("pw".into())),
        "client".into(),
    );
    let dialer = target
        .dialer(None, TabId::test(1), Some(&leg))
        .expect("a gateway dialer");

    let dialled = tokio::time::timeout(Duration::from_secs(60), dialer.dial())
        .await
        .expect("the dial ends");

    assert!(dialled.is_err(), "nothing but a closing gateway answered");
    assert!(
        server.accept().now_or_never().is_none(),
        "the server is never dialled directly"
    );
    assert!(
        dialled_gateway.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "the gateway was dialled"
    );
    accepted.abort();
}

#[test]
fn a_required_gateway_refuses_a_session_without_one_and_forces_every_connection_through_it() {
    use transitus_core::model::{RdpChannelGate, RdpGatewayUsage};

    let required = RdpChannelGate {
        gateway_required: true,
        ..RdpChannelGate::default()
    };
    let direct = target(RdpSecurity::Nla);
    assert_eq!(
        direct.clone().under(&required).map(|_| ()),
        Err(strings::RDP_GATEWAY_REQUIRED)
    );
    assert!(direct.under(&RdpChannelGate::default()).is_ok());

    let mut gateway = through_gateway(target(RdpSecurity::Nla), GatewayCredential::Ask);
    if let Some(route) = &mut gateway.gateway {
        route.usage = RdpGatewayUsage::BypassLocal;
    }
    let free = gateway
        .clone()
        .under(&RdpChannelGate::default())
        .expect("allowed");
    assert_eq!(
        free.gateway.map(|route| route.usage),
        Some(RdpGatewayUsage::BypassLocal),
        "without the policy the session's usage stands"
    );
    let forced = gateway.under(&required).expect("has a gateway");
    assert_eq!(
        forced.gateway.map(|route| route.usage),
        Some(RdpGatewayUsage::Always)
    );
}

#[test]
fn rpc_over_http_reaches_the_target_and_still_refuses_a_jump_host_or_proxy() {
    use transitus_core::model::RdpGatewayTransport;

    let gateway = RdpGateway {
        host: "gw.example.com".into(),
        port: None,
        credential: GatewayCredential::SameAsSession,
        usage: Default::default(),
        transport: RdpGatewayTransport::RpcOverHttp,
    };
    let server = ("win.example", 3389);
    let target =
        GatewayTarget::resolve(&gateway, false, &ProxyMode::System, server).expect("connectable");
    assert_eq!(target.transport, RdpGatewayTransport::RpcOverHttp);
    assert!(!target.same_as(&GatewayTarget {
        transport: RdpGatewayTransport::Http,
        ..target.clone()
    }));

    assert_eq!(
        GatewayTarget::resolve(&gateway, true, &ProxyMode::System, server),
        Err(strings::RDP_GATEWAY_WITH_HOP.to_owned()),
        "its own jump host or proxy"
    );
    let custom = ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Http,
        host: "proxy.example".into(),
        port: 3128,
        credential: None,
        username: None,
        socks_version: Default::default(),
    });
    assert_eq!(
        GatewayTarget::resolve(&gateway, false, &custom, server),
        Err(strings::RDP_GATEWAY_WITH_HOP.to_owned()),
        "the app-wide proxy"
    );
}

/// A saved session behind an RPC over HTTP gateway that signs in with its own credential, and
/// at the server's screen with the card of a redirected reader.
fn saved_rpch_card_session(dir: &Path, credential: GatewayCredential) -> Session {
    use transitus_core::model::{RdpGatewayTransport, RdpShare, RdpSmartCardShare};

    let mut session = saved_gateway_session(dir, None);
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        config.channels.smartcard = Some(RdpShare::On(RdpSmartCardShare {
            reader: "Reader 0".into(),
            sign_in_without_nla: true,
        }));
        if let Some(RdpGatewayChoice::Via(gateway)) = &mut config.gateway {
            gateway.transport = RdpGatewayTransport::RpcOverHttp;
            gateway.credential = credential;
        }
    }
    TypedStore::<Session>::open(dir, STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("save");
    session
}

#[test]
fn a_smart_card_sign_in_through_rpc_over_http_as_the_session_is_refused_at_connect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();

    let session = saved_rpch_card_session(dir.path(), GatewayCredential::SameAsSession);
    let target = resolve(&session, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable");
    let _ = rdp.ask_account(Ok(target), None, false);
    assert!(rdp.has_prompt(), "a notice");
    assert!(rdp.prompts.account_request().is_none(), "no account dialog");
    let _ = rdp.update(Message::Prompt(prompt::Message::Dismiss), &mut windows);
    assert!(!rdp.has_prompt());

    let asked = saved_rpch_card_session(dir.path(), GatewayCredential::Ask);
    let target = resolve(&asked, &ProxyMode::System, false)
        .expect("an RDP session")
        .expect("connectable");
    let _ = rdp.ask_account(Ok(target), None, false);
    assert!(
        gateway_ask(&rdp).is_some(),
        "an asked gateway account connects with the card"
    );
}

#[tokio::test]
async fn a_linked_gateway_credential_is_read_once_off_the_ui_thread() {
    use std::sync::atomic::Ordering;

    use super::links::{feed, outputs_waiting, sessions};
    use crate::session_lock::link_fixture::LinkedVault;

    let linked = LinkedVault::new(Some("gw-carol"), "gw from the source");
    let elsewhere = linked.fetches_elsewhere();
    let server = linked.put_password("alice", "pw");
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = sessions(&linked, &dir);
    let mut windows = windows();
    let base = with_credential(&local(target(RdpSecurity::Nla)), Some(server));

    let effects = rdp.ask_account(
        Ok(through_gateway(base, GatewayCredential::Use(linked.link))),
        None,
        false,
    );

    assert_eq!(
        linked.fake.fetches(),
        0,
        "update returned before the source was read"
    );
    let read = outputs_waiting(effects.task).await;
    assert!(
        elsewhere.load(Ordering::SeqCst),
        "fetched off the calling thread"
    );
    feed(&mut rdp, &mut windows, read);
    assert!(!rdp.has_prompt(), "both accounts come from the vault");
    assert_eq!(linked.fake.fetches(), 1, "read once for the whole connect");
    let tab = first_tab(&windows);
    assert_eq!(
        rdp.entries[&tab]
            .waiting
            .as_ref()
            .expect("waiting")
            .username(),
        "alice"
    );
    assert_eq!(
        waiting_gateway(&rdp, tab),
        ("gw-carol".into(), "gw from the source".into())
    );
}

#[tokio::test]
async fn one_link_for_the_server_and_the_gateway_is_read_once() {
    use super::links::{feed, outputs_waiting, sessions};
    use crate::session_lock::link_fixture::LinkedVault;

    let linked = LinkedVault::new(Some("carol"), "shared secret");
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = sessions(&linked, &dir);
    let mut windows = windows();
    let base = with_credential(&local(target(RdpSecurity::Nla)), Some(linked.link));

    let effects = rdp.ask_account(
        Ok(through_gateway(base, GatewayCredential::Use(linked.link))),
        None,
        false,
    );
    let read = outputs_waiting(effects.task).await;
    feed(&mut rdp, &mut windows, read);

    assert_eq!(linked.fake.fetches(), 1);
    let tab = first_tab(&windows);
    assert_eq!(
        waiting_gateway(&rdp, tab),
        ("carol".into(), "shared secret".into())
    );
}
