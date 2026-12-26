//! RDP sessions resolve their settings through protocol profiles: a saved session over its
//! profile, a quick connect over the default profile, every connect and reconnect reading the
//! profiles on disk again.

use tokio::net::TcpListener;
use transitus_core::model::{
    ClipboardSharing, CredentialChoice, CredentialRef, GatewayCredential, ProfileProtocol,
    ProxyChoice, RdpBarPosition, RdpDriveShare, RdpGateway, RdpGatewayChoice, RdpMonitorChoice,
    RdpProtocolProfile, RdpShare, RdpSmartCardShare,
};
use transitus_core::profiles::Profiles;
use transitus_rdp::{Refreshed, RetryRefresh as _};

use super::*;
use crate::remote_profiles::QuickProfile;
use crate::session::prompt::EnteredCredential;
use crate::session::spec::OneTimeLogin;

/// An RDP session that sets nothing but its host.
fn bare(host: &str) -> Session {
    saved(ProtocolConfig::Rdp(RdpSessionConfig {
        host: host.into(),
        port: None,
        display: Default::default(),
        credential: None,
        proxy: None,
        security: None,
        connect_timeout_secs: None,
        connect_attempts: None,
        channels: Default::default(),
        action_bar: None,
        action_bar_position: None,
        gateway: None,
    }))
}

fn set_rdp(session: &mut Session, change: impl FnOnce(&mut RdpSessionConfig)) {
    if let ProtocolConfig::Rdp(config) = &mut session.protocol {
        change(config);
    }
}

/// A data directory with the saved sessions and the app's RDP sessions reading it.
struct Desk {
    dir: tempfile::TempDir,
    store: TypedStore<Session>,
    rdp: RdpSessions,
}

impl Desk {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = TypedStore::<Session>::open(dir.path(), STORE_BACKUPS).expect("store");
        let mut rdp = RdpSessions::default();
        rdp.open_system(dir.path(), VaultSlot::default(), false);
        Self { dir, store, rdp }
    }

    fn save(&self, session: &Session) {
        self.store.save(session).expect("save the session");
    }

    /// Saves `session` leaving its port to the profile.
    fn save_bare(&self, session: &Session) {
        self.save(session);
    }

    /// Makes the default RDP profile `edit` made to an empty one; replaces an earlier default.
    fn default_profile(&self, edit: impl FnOnce(&mut RdpProtocolProfile)) {
        let mut profile = RdpProtocolProfile::empty("Lab".into());
        edit(&mut profile);
        let mut profiles = Profiles::<RdpProtocolProfile>::open(self.dir.path()).expect("profiles");
        profiles.store.save(&profile).expect("save the profile");
        profiles.set_default(Some(profile.id)).expect("default");
    }

    fn target(&self, session: &Session) -> RdpTarget {
        self.target_with(session, &ProxyMode::System, false)
            .expect("connectable")
    }

    fn target_with(
        &self,
        session: &Session,
        proxy: &ProxyMode,
        locked_proxy: bool,
    ) -> Result<RdpTarget, String> {
        self.rdp
            .saved_target(session.id, proxy, locked_proxy)
            .expect("an RDP session")
    }
}

fn quick_request(port: u16) -> QuickConnect {
    QuickConnect {
        protocol: QuickProtocol::Rdp,
        username: None,
        host: "quick.example".into(),
        port,
        port_typed: port != QuickProtocol::Rdp.default_port(),
    }
}

fn app_proxy() -> ProxyMode {
    ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Socks,
        host: "app-proxy".into(),
        port: 1080,
        credential: None,
        username: None,
        socks_version: SocksVersion::V5,
    })
}

fn via(host: &str, credential: GatewayCredential) -> RdpGatewayChoice {
    RdpGatewayChoice::Via(RdpGateway {
        host: host.into(),
        port: None,
        credential,
        usage: Default::default(),
        transport: Default::default(),
    })
}

#[test]
fn a_session_that_resolves_to_a_gateway_connects_through_it_and_never_through_a_chain() {
    let desk = Desk::new();
    let gateway = via("gw.example.com", GatewayCredential::SameAsSession);

    let mut own = bare("own.example");
    set_rdp(&mut own, |config| config.gateway = Some(gateway.clone()));
    desk.save(&own);
    let target = desk.target(&own);
    let through = target.gateway.as_ref().expect("the session's own gateway");
    assert_eq!(through.endpoint.authority(), "gw.example.com:443");
    assert_eq!(through.credential, GatewayCredential::SameAsSession);
    assert!(target.chain.is_none());
    assert_eq!(
        target.route().as_deref(),
        Some("RD Gateway gw.example.com:443 -> own.example:3389")
    );
    assert_eq!(
        (target.host.as_str(), target.port),
        ("own.example", 3389),
        "the server stays the destination"
    );

    let inheriting = bare("inherits.example");
    desk.save(&inheriting);
    desk.default_profile(|profile| profile.rdp.gateway = Some(gateway.clone()));
    assert!(
        desk.target(&inheriting).gateway.is_some(),
        "the gateway of its protocol profile"
    );

    let mut direct = bare("direct.example");
    set_rdp(&mut direct, |config| {
        config.gateway = Some(RdpGatewayChoice::None);
    });
    desk.save(&direct);
    let target = desk.target(&direct);
    assert_eq!(target.gateway, None, "none overrides it");
    assert_eq!(target.route(), None);
}

#[test]
fn a_gateway_with_a_jump_host_or_a_proxy_for_its_host_is_refused_never_connected_around() {
    use transitus_core::settings::SystemProxy;

    use crate::session::spec::test_proxy::Injected;

    let desk = Desk::new();
    let refused = Err(strings::RDP_GATEWAY_WITH_HOP.to_owned());
    let mut session = bare("win.example");
    set_rdp(&mut session, |config| {
        config.gateway = Some(via("gw.example.com", GatewayCredential::SameAsSession));
    });
    desk.save(&session);
    let outcome =
        |proxy: &ProxyMode, locked: bool| desk.target_with(&session, proxy, locked).map(|_| ());

    assert_eq!(outcome(&ProxyMode::System, false), Ok(()));
    assert_eq!(outcome(&app_proxy(), false), refused, "app-wide custom");
    assert_eq!(outcome(&app_proxy(), true), refused, "locked custom proxy");
    {
        let _system = Injected::new(SystemProxy::from_env(|name| {
            (name == "HTTPS_PROXY").then(|| "http://corp-proxy:3128".to_owned())
        }));
        assert_eq!(
            outcome(&ProxyMode::System, false),
            refused,
            "a system proxy for the gateway's host"
        );
    }
    {
        let _system = Injected::new(SystemProxy::from_env(|name| match name {
            "HTTPS_PROXY" => Some("http://corp-proxy:3128".to_owned()),
            "NO_PROXY" => Some("gw.example.com".to_owned()),
            _ => None,
        }));
        assert_eq!(
            outcome(&ProxyMode::System, false),
            Ok(()),
            "the system bypasses the gateway's host"
        );
    }

    let mut own_proxy = session.clone();
    set_rdp(&mut own_proxy, |config| {
        config.proxy = Some(ProxyRef::http("proxy", 3128, None).into());
    });
    desk.save(&own_proxy);
    assert_eq!(
        desk.target_with(&own_proxy, &ProxyMode::System, false)
            .map(|_| ()),
        refused,
        "its own proxy"
    );
    assert_eq!(
        desk.target_with(&own_proxy, &ProxyMode::System, true)
            .map(|_| ()),
        refused,
        "its own proxy, even while a lock would ignore it"
    );

    let jump = super::jump_host("bastion", 22, None);
    desk.save(&jump);
    let mut jumped = session.clone();
    set_rdp(&mut jumped, |config| {
        config.proxy = Some(ProxyRef::Session(jump.id).into());
    });
    desk.save(&jumped);
    assert_eq!(
        desk.target_with(&jumped, &ProxyMode::System, false)
            .map(|_| ()),
        refused,
        "its own jump host"
    );
    assert_eq!(
        crate::strings::form_error(crate::dialogs::session_editor::ErrorKind::RdpGatewayWithJump),
        strings::RDP_GATEWAY_WITH_HOP,
        "the editor says the same"
    );
}

#[test]
fn a_target_with_a_gateway_is_never_dialled_without_its_gateway_leg() {
    let desk = Desk::new();
    let mut session = bare("win.example");
    set_rdp(&mut session, |config| {
        config.gateway = Some(via("gw.example.com", GatewayCredential::Ask));
    });
    desk.save(&session);
    let target = desk.target(&session);
    assert_eq!(
        target.dialer(None, TabId::test(1), None).map(|_| ()),
        Err(strings::SESSION_NOT_AVAILABLE.to_owned())
    );
}

#[test]
fn a_gateway_vault_entry_a_profile_chose_is_named_in_the_gateway_question() {
    let desk = Desk::new();
    let entry = CredentialRef::random();
    let session = bare("win.example");
    desk.save(&session);
    desk.default_profile(|profile| {
        profile.rdp.gateway = Some(via("gw.example.com", GatewayCredential::Use(entry)));
    });
    let inherited = desk.target(&session).gateway.expect("a gateway");
    assert!(
        inherited
            .sign_in_note()
            .is_some_and(|note| note.contains("inherited")),
        "{inherited:?}"
    );

    let mut own = bare("own.example");
    set_rdp(&mut own, |config| {
        config.gateway = Some(via("gw.example.com", GatewayCredential::Use(entry)));
    });
    desk.save(&own);
    assert_eq!(
        desk.target(&own).gateway.expect("a gateway").sign_in_note(),
        None,
        "the session chose it"
    );
}

#[test]
fn a_profile_provides_what_the_session_leaves_unset() {
    let desk = Desk::new();
    let share = tempfile::tempdir().expect("share");
    desk.default_profile(|profile| {
        profile.endpoint.port = Some(3391);
        profile.rdp.security = Some(RdpSecurity::TlsOnly);
        profile.rdp.scale = Some(RdpScale::Percent(125));
        profile.connect.attempts = Some(9);
        profile.connect.timeout_secs = Some(12);
        profile.rdp.clipboard = Some(ClipboardSharing::Off);
        profile.rdp.drive = Some(RdpShare::On(RdpDriveShare::new(share.path())));
        profile.rdp.smartcard = Some(RdpShare::On(RdpSmartCardShare {
            reader: "Reader".into(),
            sign_in_without_nla: false,
        }));
        profile.rdp.monitors = Some(RdpMonitorChoice {
            on_monitors: true,
            span: true,
            ..Default::default()
        });
    });
    let session = bare("win.example");
    desk.save_bare(&session);

    let target = desk.target(&session);

    assert_eq!(
        (target.host.as_str(), target.port, target.security),
        ("win.example", 3391, RdpSecurity::TlsOnly)
    );
    assert_eq!(target.endpoint(), "win.example:3391");
    assert_eq!(target.scale_percent, Some(125));
    assert_eq!(target.connect.max_attempts(), 9);
    assert_eq!(
        target.connect.per_attempt(),
        std::time::Duration::from_secs(12)
    );
    let channels = desk.rdp.channel_settings(&target.key);
    assert_eq!(channels.clipboard, ClipboardSharing::Off);
    assert_eq!(
        channels.drive.as_ref().map(|share| share.path.clone()),
        Some(share.path().to_owned())
    );
    assert_eq!(
        channels.smartcard.as_ref().map(|card| card.reader.as_str()),
        Some("Reader")
    );
    let (_, planned, _) = TabChannels::plan(&channels, RdpChannelGate::default());
    assert!(planned.shares_drive() && planned.shares_smartcard());
    let monitors = desk.rdp.saved_monitors(&target.key);
    assert!(monitors.on_monitors && monitors.span);
}

#[test]
fn what_the_session_sets_wins_over_the_profile() {
    let desk = Desk::new();
    desk.default_profile(|profile| {
        profile.endpoint.port = Some(3391);
        profile.rdp.security = Some(RdpSecurity::TlsOnly);
        profile.rdp.scale = Some(RdpScale::Percent(125));
        profile.connect.attempts = Some(9);
        profile.rdp.clipboard = Some(ClipboardSharing::Off);
    });
    let mut session = saved(rdp(RdpSecurity::Nla, None));
    set_rdp(&mut session, |config| {
        config.channels.clipboard = Some(ClipboardSharing::Both);
    });
    desk.save(&session);

    let target = desk.target(&session);

    assert_eq!((target.port, target.security), (3390, RdpSecurity::Nla));
    assert_eq!(
        (target.scale_percent, target.connect.max_attempts()),
        (Some(150), 3)
    );
    assert_eq!(
        desk.rdp.channel_settings(&target.key).clipboard,
        ClipboardSharing::Both
    );
}

#[test]
fn an_empty_profile_directory_changes_nothing() {
    let desk = Desk::new();
    let session = saved(rdp(RdpSecurity::TlsOnly, None));
    desk.save(&session);

    let resolved = desk.target(&session);
    let raw = resolve(&session, &ProxyMode::System, false)
        .expect("RDP")
        .expect("resolves");

    assert_eq!(
        resolved,
        RdpTarget {
            folder: None,
            // The title the session leaves to inheritance, resolved to the built-in one.
            tab_title: transitus_core::tab_title::TabTitle::app_default(),
            ..raw
        }
    );
    let bare = bare("win.example");
    desk.save_bare(&bare);
    let target = desk.target(&bare);
    assert_eq!(
        (target.port, target.security, target.connect.max_attempts()),
        (3389, RdpSecurity::Nla, 5)
    );
}

fn gated(change: impl FnOnce(&mut RdpChannelGate)) -> RdpChannelGate {
    let mut gate = RdpChannelGate::default();
    change(&mut gate);
    gate
}

#[test]
fn the_gate_restricts_a_profile_clipboard_drive_and_smart_card_like_session_values() {
    let desk = Desk::new();
    let share = tempfile::tempdir().expect("share");
    desk.default_profile(|profile| {
        profile.rdp.clipboard = Some(ClipboardSharing::Both);
        profile.rdp.drive = Some(RdpShare::On(RdpDriveShare::new(share.path())));
        profile.rdp.smartcard = Some(RdpShare::On(RdpSmartCardShare {
            reader: "Reader".into(),
            sign_in_without_nla: true,
        }));
    });
    let session = bare("win.example");
    desk.save_bare(&session);
    let key = desk.target(&session).key;
    let channels = desk.rdp.channel_settings(&key);

    let (config, open, _) = TabChannels::plan(&channels, RdpChannelGate::default());
    assert!(open.shares_drive() && open.shares_smartcard());
    assert_eq!(config.clipboard, ClipboardSharing::Both);

    let (config, no_clipboard, _) =
        TabChannels::plan(&channels, gated(|gate| gate.clipboard = false));
    assert_eq!(config.clipboard, ClipboardSharing::Off);
    assert!(no_clipboard.shares_drive() && no_clipboard.shares_smartcard());

    let (_, no_drive, _) =
        TabChannels::plan(&channels, gated(|gate| gate.drive_redirection = false));
    assert!(!no_drive.shares_drive() && no_drive.shares_smartcard());

    let (_, no_card, _) =
        TabChannels::plan(&channels, gated(|gate| gate.smartcard_redirection = false));
    assert!(!no_card.shares_smartcard() && no_card.shares_drive());

    assert!(RdpChannelGate::default().signs_in_with_card(&channels));
    assert!(!gated(|gate| gate.smartcard_nla_fallback = false).signs_in_with_card(&channels));
    assert!(!gated(|gate| gate.smartcard_redirection = false).signs_in_with_card(&channels));
}

#[test]
fn a_policy_forbidding_tls_only_refuses_a_session_whose_profile_asks_for_it() {
    let mut desk = Desk::new();
    desk.default_profile(|profile| profile.rdp.security = Some(RdpSecurity::TlsOnly));
    let session = bare("win.example");
    desk.save_bare(&session);
    let target = desk.target(&session);
    desk.rdp.gate = tls_only_forbidden();
    let mut windows = windows();

    assert!(!desk.rdp.gate.permits(target.security));
    let _ = desk.rdp.ask_account(Ok(target), None, false);

    assert!(desk.rdp.has_prompt(), "a notice, not an account dialog");
    assert_eq!(
        windows.main_workspace().map_or(0, |w| w.tabs().count()),
        0,
        "nothing was opened"
    );
    let _ = desk
        .rdp
        .update(Message::Prompt(prompt::Message::Dismiss), &mut windows);
    assert!(!desk.rdp.has_prompt());
}

#[test]
fn a_jump_host_from_the_profile_is_the_route_and_a_loop_through_it_fails_before_connecting() {
    let desk = Desk::new();
    let jump = jump_host("bastion", 22, None);
    desk.save(&jump);
    desk.default_profile(|profile| {
        profile.connect_through.connect_through =
            Some(ProxyChoice::Via(ProxyRef::Session(jump.id)));
    });
    let session = bare("win.example");
    desk.save_bare(&session);

    let target = desk.target(&session);

    assert_eq!(target.route().as_deref(), Some("bastion -> win-desk"));
    assert_eq!((target.host.as_str(), target.port), ("win.example", 3389));

    desk.default_profile(|profile| {
        profile.connect_through.connect_through =
            Some(ProxyChoice::Via(ProxyRef::Session(session.id)));
    });
    let error = desk
        .target_with(&session, &ProxyMode::System, false)
        .expect_err("a session that jumps through itself");
    assert!(error.contains("cycle"), "{error}");
}

#[test]
fn a_locked_proxy_ignores_a_profile_jump_host_but_keeps_the_app_wide_proxy() {
    let desk = Desk::new();
    let jump = jump_host("bastion", 22, None);
    desk.save(&jump);
    desk.default_profile(|profile| {
        profile.connect_through.connect_through =
            Some(ProxyChoice::Via(ProxyRef::Session(jump.id)));
    });
    let session = bare("win.example");
    desk.save_bare(&session);

    let open = desk
        .target_with(&session, &app_proxy(), false)
        .expect("route");
    let locked = desk
        .target_with(&session, &app_proxy(), true)
        .expect("route");
    let direct = desk
        .target_with(&session, &ProxyMode::System, true)
        .expect("route");

    assert!(open.route().expect("route").contains("bastion"));
    let route = locked.route().expect("through the app-wide proxy");
    assert!(
        route.contains("app-proxy") && !route.contains("bastion"),
        "{route}"
    );
    assert!(direct.chain.is_none(), "the profile jump is ignored");
}

#[tokio::test]
async fn the_port_of_the_profile_is_dialled_and_the_port_of_the_session_wins() {
    let server = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = server.local_addr().expect("addr").port();
    let desk = Desk::new();
    desk.default_profile(|profile| profile.endpoint.port = Some(port));
    let session = bare("127.0.0.1");
    desk.save_bare(&session);
    let target = desk.target(&session);

    let dialer = target.dialer(None, TabId::test(1), None).expect("direct");
    let dialed = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(dialer.dial(), server.accept())
    })
    .await
    .expect("dialed in time");

    assert_eq!(target.port, port);
    assert!(
        dialed.0.is_ok() && dialed.1.is_ok(),
        "the profile port took the call"
    );

    let mut own = bare("127.0.0.1");
    set_rdp(&mut own, |config| config.port = Some(3399));
    desk.save(&own);
    assert_eq!(desk.target(&own).port, 3399);
}

#[test]
fn a_manual_reconnect_picks_up_an_edited_profile_and_the_monitor_picker_starts_from_it() {
    let mut desk = Desk::new();
    // The picker drops `on_monitors` when the host lists no monitors (a headless Linux run), so
    // the test lists its own instead of reading the platform's.
    desk.rdp.monitor_source = two_monitors;
    desk.default_profile(|profile| profile.endpoint.port = Some(3391));
    let session = bare("win.example");
    desk.save_bare(&session);
    let mut windows = windows();
    let target = desk.target(&session);
    let tab = connect(&mut desk.rdp, &mut windows, target);
    assert_eq!(desk.rdp.entries[&tab].target.endpoint(), "win.example:3391");

    desk.default_profile(|profile| {
        profile.endpoint.port = Some(3392);
        profile.rdp.monitors = Some(RdpMonitorChoice {
            on_monitors: true,
            ..Default::default()
        });
    });
    let _ = desk
        .rdp
        .update(Message::Bar(tab, BarAction::Reconnect), &mut windows);
    finish_reconnect(&mut desk.rdp, &mut windows);

    assert_eq!(desk.rdp.entries[&tab].target.endpoint(), "win.example:3392");
    assert!(
        desk.rdp
            .monitor_choice(&desk.rdp.entries[&tab].target.key)
            .on_monitors
    );
}

#[test]
fn an_automatic_reconnect_follows_an_edited_profile() {
    let mut desk = Desk::new();
    let session = bare("win.example");
    desk.save_bare(&session);
    let mut windows = windows();
    let target = desk.target(&session);
    let tab = connect(&mut desk.rdp, &mut windows, target);
    let mut hook = desk
        .rdp
        .saved_retry(tab, RdpChannelSettings::default())
        .expect("a saved tab retries with the saved session");
    assert!(matches!(hook.refresh(), Refreshed::Keep), "nothing edited");

    desk.default_profile(|profile| {
        profile.connect.attempts = Some(8);
        profile.rdp.security = Some(RdpSecurity::TlsOnly);
    });
    let Refreshed::Update(next) = hook.refresh() else {
        panic!("the edited profile is a new target");
    };

    assert_eq!((next.host.as_str(), next.port), ("win.example", 3389));
    assert_eq!(next.security, RdpSecurity::TlsOnly);
    assert_eq!(next.connect.attempts(), 8);
    assert!(matches!(hook.refresh(), Refreshed::Keep), "applied once");

    desk.default_profile(|profile| profile.endpoint.port = Some(3392));
    let Refreshed::Stop(reason) = hook.refresh() else {
        panic!("another port needs the user");
    };
    assert_eq!(reason, strings::RDP_RETRY_STOP_ENDPOINT);

    desk.default_profile(|profile| {
        profile.rdp.clipboard = Some(ClipboardSharing::Off);
    });
    let Refreshed::Stop(reason) = hook.refresh() else {
        panic!("other channels need the user");
    };
    assert_eq!(reason, strings::RDP_RETRY_STOP_CHANNELS);
}

#[test]
fn a_quick_connect_takes_the_behaviour_and_port_of_the_default_profile() {
    let desk = Desk::new();
    desk.default_profile(|profile| {
        profile.endpoint.port = Some(3391);
        profile.rdp.security = Some(RdpSecurity::TlsOnly);
        profile.rdp.scale = Some(RdpScale::Percent(125));
        profile.connect.attempts = Some(9);
    });
    let profiles = desk.rdp.profiles.load(Some(desk.dir.path()));
    let quick = |port_typed, request: &QuickConnect| {
        let defaults = QuickProfile::new(&profiles, ProfileProtocol::Rdp, port_typed);
        RdpTarget::quick(request, &defaults, &ProxyMode::System)
            .expect("RDP")
            .expect("resolves")
    };

    let untyped = quick(false, &quick_request(3389));
    assert_eq!(
        (untyped.port, untyped.security),
        (3391, RdpSecurity::TlsOnly)
    );
    assert_eq!(
        (untyped.scale_percent, untyped.connect.max_attempts()),
        (Some(125), 9)
    );
    assert_eq!(untyped.title, "quick.example:3391");
    assert_eq!(
        untyped.key,
        RdpKey::Quick {
            host: "quick.example".into(),
            port: 3391,
            username: None,
        },
        "the tab key stores the resolved port"
    );
    assert_eq!(
        untyped.key.to_string().parse::<RdpKey>(),
        Ok(untyped.key.clone())
    );

    let typed = quick(true, &quick_request(3400));
    assert_eq!((typed.port, typed.security), (3400, RdpSecurity::TlsOnly));
}

#[test]
fn a_quick_connect_never_takes_a_credential_or_jump_host_from_the_profile() {
    let desk = Desk::new();
    let jump = jump_host("bastion", 22, None);
    desk.save(&jump);
    desk.default_profile(|profile| {
        profile.login.credential = Some(CredentialRef::random().into());
        profile.login.user_name = Some("someone".into());
        profile.connect_through.connect_through =
            Some(ProxyChoice::Via(ProxyRef::Session(jump.id)));
    });
    let profiles = desk.rdp.profiles.load(Some(desk.dir.path()));
    let defaults = QuickProfile::new(&profiles, ProfileProtocol::Rdp, true);

    let target = RdpTarget::quick(&quick_request(3389), &defaults, &ProxyMode::System)
        .expect("RDP")
        .expect("resolves");

    assert_eq!(target.credential, None);
    assert!(target.chain.is_none(), "no jump host");
    let proxied = RdpTarget::quick(&quick_request(3389), &defaults, &app_proxy())
        .expect("RDP")
        .expect("resolves");
    assert!(proxied.route().expect("route").contains("app-proxy"));
}

#[test]
fn a_quick_tab_plans_its_channels_from_the_default_profile_and_a_restored_key_keeps_its_port() {
    let desk = Desk::new();
    desk.default_profile(|profile| {
        profile.endpoint.port = Some(3391);
        profile.rdp.clipboard = Some(ClipboardSharing::Off);
    });
    let key = RdpKey::Quick {
        host: "quick.example".into(),
        port: 3392,
        username: None,
    };
    assert_eq!(
        desk.rdp.channel_settings(&key).clipboard,
        ClipboardSharing::Off
    );

    let restored = desk
        .rdp
        .quick_target(&quick_request(3392), true, &ProxyMode::System)
        .expect("RDP")
        .expect("resolves");
    assert_eq!(restored.port, 3392, "a restored key counts as typed");
}

#[test]
fn the_action_bar_flag_of_a_tab_is_the_resolved_unit() {
    let desk = Desk::new();
    let session = bare("win.example");
    desk.save_bare(&session);
    assert!(
        desk.target(&session).action_bar,
        "nothing sets it: the built-in"
    );

    desk.default_profile(|profile| profile.remote_desktop.action_bar = Some(false));
    assert!(!desk.target(&session).action_bar);

    let mut own = bare("own.example");
    set_rdp(&mut own, |rdp| rdp.action_bar = Some(true));
    desk.save_bare(&own);
    assert!(desk.target(&own).action_bar, "the session wins");

    let profiles = desk.rdp.profiles.load(Some(desk.dir.path()));
    let defaults = QuickProfile::new(&profiles, ProfileProtocol::Rdp, false);
    let quick = RdpTarget::quick(&quick_request(3389), &defaults, &ProxyMode::System)
        .expect("RDP")
        .expect("resolves");
    assert!(!quick.action_bar);
}

#[test]
fn the_bar_position_of_a_tab_is_the_resolved_unit() {
    let desk = Desk::new();
    let session = bare("win.example");
    desk.save_bare(&session);
    assert_eq!(
        desk.target(&session).bar_position,
        RdpBarPosition::Left,
        "nothing sets it: the built-in"
    );

    desk.default_profile(|profile| profile.rdp.action_bar_position = Some(RdpBarPosition::Top));
    assert_eq!(desk.target(&session).bar_position, RdpBarPosition::Top);

    let mut own = bare("own.example");
    set_rdp(&mut own, |rdp| {
        rdp.action_bar_position = Some(RdpBarPosition::Bottom);
    });
    desk.save_bare(&own);
    assert_eq!(
        desk.target(&own).bar_position,
        RdpBarPosition::Bottom,
        "the session wins"
    );

    let profiles = desk.rdp.profiles.load(Some(desk.dir.path()));
    let defaults = QuickProfile::new(&profiles, ProfileProtocol::Rdp, false);
    let quick = RdpTarget::quick(&quick_request(3389), &defaults, &ProxyMode::System)
        .expect("RDP")
        .expect("resolves");
    assert_eq!(quick.bar_position, RdpBarPosition::Top);
}

/// The edge the RDP tab `tab` draws its action bar on.
fn tab_bar_position(windows: &mut WindowModes, tab: TabId) -> RdpBarPosition {
    let (_, chrome) = windows.display_tab_mut::<RdpTab>(tab).expect("an RDP tab");
    chrome.bar_position()
}

#[test]
fn saving_the_rdp_default_moves_the_action_bar_of_the_open_tabs_that_inherit_it_without_reconnecting()
 {
    let mut desk = Desk::new();
    let inheriting = bare("win.example");
    desk.save_bare(&inheriting);
    let mut own = bare("own.example");
    set_rdp(&mut own, |rdp| {
        rdp.action_bar_position = Some(RdpBarPosition::Bottom);
    });
    desk.save_bare(&own);
    let mut windows = windows();
    let target = desk.target(&inheriting);
    let follower = connect(&mut desk.rdp, &mut windows, target);
    let target = desk.target(&own);
    let owner = connect(&mut desk.rdp, &mut windows, target);
    let generation = desk.rdp.entries[&follower].generation;
    assert_eq!(
        tab_bar_position(&mut windows, follower),
        RdpBarPosition::Left
    );

    desk.default_profile(|profile| profile.rdp.action_bar_position = Some(RdpBarPosition::Right));
    reapply(&mut desk, &mut windows);

    assert_eq!(
        tab_bar_position(&mut windows, follower),
        RdpBarPosition::Right
    );
    assert_eq!(
        tab_bar_position(&mut windows, owner),
        RdpBarPosition::Bottom,
        "its own"
    );
    assert_eq!(
        desk.rdp.entries[&follower].generation, generation,
        "nothing reconnected"
    );

    Profiles::<RdpProtocolProfile>::open(desk.dir.path())
        .expect("profiles")
        .set_default(None)
        .expect("no default");
    reapply(&mut desk, &mut windows);
    assert_eq!(
        tab_bar_position(&mut windows, follower),
        RdpBarPosition::Left,
        "the built-in"
    );
}

#[test]
fn a_profile_credential_is_used_and_named_and_a_session_set_one_is_not_marked() {
    use crate::credential_origin::Verdict;

    let desk = Desk::new();
    let credential = CredentialRef::random();
    desk.default_profile(|profile| profile.login.credential = Some(credential.into()));
    let session = bare("win.lan");
    desk.save_bare(&session);

    let target = desk.target(&session);
    assert_eq!(
        target.credential,
        Some(credential),
        "the certificate comes first"
    );
    let inherited = target.inherited_login.as_ref().expect("inherited");
    assert_eq!(inherited.verdict, Verdict::Use);
    assert_eq!(
        target.sign_in_note(),
        Some(strings::inherited_sign_in_note(true, "Default (Lab)"))
    );

    let mut own = bare("win.lan");
    let own_credential = CredentialRef::random();
    set_rdp(&mut own, |config| {
        config.credential = Some(own_credential.into());
    });
    desk.save(&own);
    let own_target = desk.target(&own);
    assert_eq!(own_target.credential, Some(own_credential));
    assert_eq!(own_target.inherited_login, None);
    assert_eq!(own_target.sign_in_note(), None);

    let profiles = ProfileInputs::default().load(Some(desk.dir.path()));
    let defaults = QuickProfile::new(&profiles, ProfileProtocol::Rdp, false);
    let quick = RdpTarget::quick(&quick_request(3389), &defaults, &ProxyMode::System)
        .expect("RDP")
        .expect("resolves");
    assert_eq!(
        (quick.credential, quick.inherited_login),
        (None, None),
        "a quick connect never takes the profile's credential"
    );
}

/// The action bar flag the RDP tab `tab` is drawn with.
fn tab_action_bar(windows: &mut WindowModes, tab: TabId) -> bool {
    let (_, chrome) = windows.display_tab_mut::<RdpTab>(tab).expect("an RDP tab");
    chrome.action_bar()
}

fn reapply(desk: &mut Desk, windows: &mut WindowModes) {
    desk.rdp.reapply_profiles(windows);
}

#[test]
fn saving_the_rdp_default_updates_the_action_bar_and_title_of_the_open_tabs_that_inherit_it() {
    use transitus_core::model::VncProtocolProfile;

    let mut desk = Desk::new();
    let inheriting = bare("win.example");
    desk.save_bare(&inheriting);
    let mut own = bare("own.example");
    set_rdp(&mut own, |rdp| rdp.action_bar = Some(true));
    desk.save_bare(&own);
    let mut windows = windows();
    let target = desk.target(&inheriting);
    let follower = connect(&mut desk.rdp, &mut windows, target);
    let target = desk.target(&own);
    let owner = connect(&mut desk.rdp, &mut windows, target);
    let profiles = desk.rdp.profiles.load(Some(desk.dir.path()));
    let defaults = QuickProfile::new(&profiles, ProfileProtocol::Rdp, false);
    let quick = RdpTarget::quick(&quick_request(3389), &defaults, &ProxyMode::System)
        .expect("RDP")
        .expect("resolves");
    let quick_tab = connect(&mut desk.rdp, &mut windows, quick);
    let generation = desk.rdp.entries[&follower].generation;
    assert!(tab_action_bar(&mut windows, follower));
    assert_eq!(label_of(&windows, follower).0, "win-desk");

    let mut other = VncProtocolProfile::empty("Lab".into());
    other.remote_desktop.action_bar = Some(false);
    let mut vnc = Profiles::<VncProtocolProfile>::open(desk.dir.path()).expect("profiles");
    vnc.store.save(&other).expect("save");
    vnc.set_default(Some(other.id)).expect("default");
    reapply(&mut desk, &mut windows);
    assert!(
        tab_action_bar(&mut windows, follower),
        "a VNC profile is not an RDP profile"
    );

    desk.default_profile(|profile| {
        profile.remote_desktop.action_bar = Some(false);
        profile.tab_title.tab_title = TabTitle {
            mode: TabTitleMode::Template,
            template: "{protocol}://{host}".into(),
        };
    });
    reapply(&mut desk, &mut windows);

    assert!(!tab_action_bar(&mut windows, follower));
    assert!(!tab_action_bar(&mut windows, quick_tab));
    assert!(tab_action_bar(&mut windows, owner), "its own");
    assert_eq!(label_of(&windows, follower).0, "rdp://win.example");
    assert_eq!(label_of(&windows, owner).0, "rdp://own.example");
    assert_eq!(label_of(&windows, quick_tab).0, "rdp://quick.example");
    assert_eq!(
        desk.rdp.entries[&follower].generation, generation,
        "nothing reconnected"
    );

    Profiles::<RdpProtocolProfile>::open(desk.dir.path())
        .expect("profiles")
        .set_default(None)
        .expect("no default");
    reapply(&mut desk, &mut windows);
    assert!(tab_action_bar(&mut windows, follower), "the built-in");
    assert_eq!(label_of(&windows, follower).0, "win-desk");
    assert!(tab_action_bar(&mut windows, owner));
}

#[test]
fn a_tab_whose_saved_session_is_gone_keeps_its_action_bar_and_title() {
    let mut desk = Desk::new();
    let session = bare("win.example");
    desk.save_bare(&session);
    desk.default_profile(|profile| profile.remote_desktop.action_bar = Some(false));
    let mut windows = windows();
    let target = desk.target(&session);
    let tab = connect(&mut desk.rdp, &mut windows, target);
    assert!(!tab_action_bar(&mut windows, tab));

    desk.store.delete(session.id).expect("delete the session");
    desk.default_profile(|profile| profile.remote_desktop.action_bar = Some(true));
    reapply(&mut desk, &mut windows);

    assert!(!tab_action_bar(&mut windows, tab));
}

#[test]
fn a_gateway_that_may_be_bypassed_is_refused_where_the_server_would_be_proxied() {
    use transitus_core::model::RdpGatewayUsage;
    use transitus_core::settings::SystemProxy;

    use crate::session::spec::test_proxy::Injected;

    let desk = Desk::new();
    let session_with = |usage: RdpGatewayUsage| {
        let mut session = bare("win.example");
        set_rdp(&mut session, |config| {
            config.gateway = Some(RdpGatewayChoice::Via(RdpGateway {
                host: "gw.example.com".into(),
                port: None,
                credential: GatewayCredential::SameAsSession,
                usage,
                transport: Default::default(),
            }));
        });
        desk.save(&session);
        session
    };
    let _system = Injected::new(SystemProxy::from_env(|name| match name {
        "HTTPS_PROXY" => Some("http://corp-proxy:3128".to_owned()),
        "NO_PROXY" => Some("gw.example.com".to_owned()),
        _ => None,
    }));
    let outcome = |usage| {
        desk.target_with(&session_with(usage), &ProxyMode::System, false)
            .map(|_| ())
    };

    assert_eq!(outcome(RdpGatewayUsage::Always), Ok(()));
    for usage in [
        RdpGatewayUsage::WhenDirectFails,
        RdpGatewayUsage::BypassLocal,
    ] {
        assert_eq!(
            outcome(usage),
            Err(strings::RDP_GATEWAY_WITH_HOP.to_owned()),
            "{usage:?} would dial the proxied server directly"
        );
    }
}

#[test]
fn a_vault_that_cannot_be_opened_stops_a_tagged_session_unless_a_login_is_chosen_for_the_connect() {
    let mut desk = Desk::new();
    let slot = VaultSlot::default();
    slot.mark_unopened();
    desk.rdp.open_system(desk.dir.path(), slot, false);
    desk.default_profile(|profile| {
        profile.login.credential = Some(CredentialChoice::Use(CredentialRef::random()));
    });
    let mut tagged = bare("tagged");
    tagged.tags = vec!["lab".to_owned()];
    let plain = bare("plain");
    desk.save_bare(&tagged);
    desk.save_bare(&plain);
    let one_time = |credential| {
        let login = OneTimeLogin {
            credential,
            transient: true,
            unsaved: None,
            source: None,
        };
        desk.rdp
            .profiles
            .one_time_target::<RdpTarget>(
                Some(desk.dir.path()),
                tagged.id,
                &login,
                &ProxyMode::System,
                false,
            )
            .expect("an RDP session")
    };

    let refused = desk.target_with(&tagged, &ProxyMode::System, false);

    assert_eq!(
        refused.expect_err("refused"),
        strings::VAULT_TAGS_UNREADABLE
    );
    assert!(desk.target(&plain).credential.is_some());
    assert!(one_time(None).is_err());
    let chosen = EnteredCredential::Saved(CredentialRef::random());
    assert!(one_time(Some(chosen)).is_ok());
}
