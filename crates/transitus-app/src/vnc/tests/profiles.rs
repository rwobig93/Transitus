//! VNC sessions resolve their settings through protocol profiles: a saved session over its
//! profile, a quick connect over the default profile, every connect and reconnect reading the
//! profiles on disk again.

use transitus_core::model::{
    CredentialRef, ProfileProtocol, ProxyChoice, ProxyRef, SocksVersion, VncClipboard,
    VncProtocolProfile, VncScaleMode,
};
use transitus_core::profiles::Profiles;
use transitus_core::profiles::protocol::FieldSource;
use transitus_core::settings::{ProxyConfig, ProxyKind};

use crate::credential_origin::Verdict;

use super::*;

/// A VNC session that sets nothing but its host.
fn bare(host: &str) -> Session {
    session(
        "desktop",
        ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: host.into(),
            port: None,
            display: Default::default(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
    )
}

fn jump_host(name: &str) -> Session {
    session(
        name,
        ProtocolConfig::Ssh(transitus_core::model::SshSessionConfig {
            host: format!("{name}.lan"),
            port: Some(22),
            ..Default::default()
        }),
    )
}

impl Data {
    /// Saves `session` leaving its port to the profile.
    fn save_bare(&self, session: &Session) {
        let store = TypedStore::<Session>::open(self.dir.path(), 3).expect("session store");
        store.save(session).expect("save the session");
    }

    /// Makes the default VNC profile `edit` made to an empty one; replaces an earlier default.
    fn default_profile(&self, edit: impl FnOnce(&mut VncProtocolProfile)) {
        let mut profile = VncProtocolProfile::empty("Lab".into());
        edit(&mut profile);
        let mut profiles = Profiles::<VncProtocolProfile>::open(self.dir.path()).expect("profiles");
        profiles.store.save(&profile).expect("save the profile");
        profiles.set_default(Some(profile.id)).expect("default");
    }

    fn target(
        &self,
        session: &Session,
        locked_proxy: bool,
        proxy: &ProxyMode,
    ) -> Result<VncTarget, String> {
        let no_chains = |_: &str, _| None;
        let env = ConnectEnv {
            proxy,
            locked_proxy,
            ..self.env(&no_chains)
        };
        VncSessions::saved_target(session.id, &env).expect("a VNC session")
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

fn quick_request(username: Option<&str>, port: u16) -> QuickConnect {
    QuickConnect {
        protocol: QuickProtocol::Vnc,
        username: username.map(str::to_owned),
        host: "quick.example".into(),
        port,
        port_typed: port != QuickProtocol::Vnc.default_port(),
    }
}

fn quick(data: &Data, request: &QuickConnect, port_typed: bool, proxy: &ProxyMode) -> VncTarget {
    let profiles = ProfileInputs::default().load(Some(data.dir.path()));
    let defaults = QuickProfile::new(&profiles, ProfileProtocol::Vnc, port_typed);
    VncTarget::quick(request, &defaults, proxy)
        .expect("VNC")
        .expect("resolves")
}

#[test]
fn a_profile_provides_what_the_session_leaves_unset() {
    let data = Data::new();
    data.default_profile(|profile| {
        profile.endpoint.port = Some(5901);
        profile.vnc.security = Some(VncSecurityPreference::VeNCrypt);
        profile.vnc.view_only = Some(true);
        profile.vnc.scale = Some(VncScaleMode::Fit);
        profile.vnc.clipboard = Some(VncClipboard::Both);
        profile.connect.attempts = Some(4);
        profile.connect.timeout_secs = Some(12);
        profile.login.user_name = Some("viewer".into());
        profile.login.credential = Some(CredentialRef::random().into());
    });
    let session = bare("kvm.lan");
    data.save_bare(&session);

    let target = data
        .target(&session, false, &ProxyMode::System)
        .expect("connectable");

    assert_eq!((target.host.as_str(), target.port), ("kvm.lan", 5901));
    let settings = &target.settings;
    assert_eq!(settings.security, VncSecurityPreference::VeNCrypt);
    assert!(settings.view_only);
    assert_eq!(settings.scale, VncScaleMode::Fit);
    assert_eq!(settings.clipboard, VncClipboard::Both);
    assert_eq!(settings.username.as_deref(), Some("viewer"));
    assert!(target.credential.is_some());
    assert_eq!(
        (target.connect.max_attempts(), target.connect.per_attempt()),
        (4, std::time::Duration::from_secs(12))
    );
}

#[test]
fn what_the_session_sets_wins_over_the_profile() {
    let data = Data::new();
    data.default_profile(|profile| {
        profile.endpoint.port = Some(5901);
        profile.vnc.view_only = Some(true);
        profile.login.user_name = Some("viewer".into());
    });
    let mut session = vnc_session("desktop", 5950, None);
    if let ProtocolConfig::Vnc(config) = &mut session.protocol {
        config.display.view_only = Some(false);
        config.display.username = Some("admin".into());
    }
    data.save(&session);

    let target = data
        .target(&session, false, &ProxyMode::System)
        .expect("connectable");

    assert_eq!(target.port, 5950);
    assert!(!target.settings.view_only);
    assert_eq!(target.settings.username.as_deref(), Some("admin"));
}

#[test]
fn an_empty_profile_directory_changes_nothing() {
    let data = Data::new();
    let session = bare("kvm.lan");
    data.save_bare(&session);
    let store = TypedStore::<Session>::open(data.dir.path(), 3).expect("store");

    let resolved = data
        .target(&session, false, &ProxyMode::System)
        .expect("connectable");
    let raw = VncTarget::from_session(&session, &store, &ProxyMode::System, false)
        .expect("VNC")
        .expect("resolves");

    assert_eq!(resolved.port, 5900);
    assert_eq!(resolved.settings.username, None);
    assert_eq!(
        VncTarget {
            folder: None,
            ..resolved
        },
        VncTarget {
            // The title the session leaves to inheritance, resolved to the built-in one.
            tab_title: TabTitle::app_default(),
            ..raw
        }
    );
}

#[test]
fn a_jump_host_from_the_profile_is_the_route_and_a_loop_through_it_fails_before_connecting() {
    let data = Data::new();
    let jump = jump_host("bastion");
    data.save(&jump);
    data.default_profile(|profile| {
        profile.connect_through.connect_through =
            Some(ProxyChoice::Via(ProxyRef::Session(jump.id)));
    });
    let session = bare("kvm.lan");
    data.save_bare(&session);

    let target = data
        .target(&session, false, &ProxyMode::System)
        .expect("connectable");

    assert_eq!(target.route(), "bastion -> desktop");

    data.default_profile(|profile| {
        profile.connect_through.connect_through =
            Some(ProxyChoice::Via(ProxyRef::Session(session.id)));
    });
    let error = data
        .target(&session, false, &ProxyMode::System)
        .expect_err("a session that jumps through itself");
    assert!(error.contains("cycle"), "{error}");
}

#[test]
fn a_locked_proxy_ignores_a_profile_jump_host_but_keeps_the_app_wide_proxy() {
    let data = Data::new();
    let jump = jump_host("bastion");
    data.save(&jump);
    data.default_profile(|profile| {
        profile.connect_through.connect_through =
            Some(ProxyChoice::Via(ProxyRef::Session(jump.id)));
    });
    let session = bare("kvm.lan");
    data.save_bare(&session);

    let locked = data.target(&session, true, &app_proxy()).expect("route");
    let direct = data
        .target(&session, true, &ProxyMode::System)
        .expect("route");

    let route = locked.route();
    assert!(
        route.contains("app-proxy") && !route.contains("bastion"),
        "{route}"
    );
    assert!(direct.chain.is_none(), "the profile jump is ignored");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_picks_up_an_edited_profile() {
    let data = Data::new();
    let (first, _first_closed) = fake_vnc_server().await;
    let (second, _second_closed) = fake_vnc_server().await;
    data.default_profile(|profile| profile.endpoint.port = Some(first.port()));
    let mut session = bare("127.0.0.1");
    if let ProtocolConfig::Vnc(config) = &mut session.protocol {
        config.display.security = Some(VncSecurityPreference::VncAuth);
        config.credential = Some(data.credential.into());
    }
    data.save_bare(&session);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let _hub = vnc.hub_rx.take();
    let _ = vnc
        .connect_saved(session.id, &env, &mut windows)
        .expect("VNC");
    let tab = only_tab(&windows);
    assert_eq!(host_port_of(&mut windows, tab), first.port());

    data.default_profile(|profile| profile.endpoint.port = Some(second.port()));
    assert_eq!(vnc.reconnect(tab, &env, &mut windows), None);

    assert_eq!(host_port_of(&mut windows, tab), second.port());
}

#[test]
fn a_quick_connect_takes_the_behaviour_and_port_of_the_default_profile() {
    let data = Data::new();
    data.default_profile(|profile| {
        profile.endpoint.port = Some(5901);
        profile.vnc.view_only = Some(true);
        profile.vnc.scale = Some(VncScaleMode::Actual);
        profile.vnc.clipboard = Some(VncClipboard::ToRemote);
        profile.login.user_name = Some("viewer".into());
    });

    let untyped = quick(&data, &quick_request(None, 5900), false, &ProxyMode::System);
    assert_eq!(untyped.port, 5901);
    assert!(untyped.settings.view_only);
    assert_eq!(untyped.settings.scale, VncScaleMode::Actual);
    assert_eq!(untyped.settings.clipboard, VncClipboard::ToRemote);
    assert_eq!(untyped.title, "quick.example:5901");
    assert_eq!(
        untyped.key,
        VncKey::Quick {
            host: "quick.example".into(),
            port: 5901,
            username: None,
        },
        "the tab key stores the resolved port"
    );
    assert_eq!(
        untyped.settings.username, None,
        "the profile user name is not applied without the opt-in"
    );

    let typed = quick(
        &data,
        &quick_request(Some("alice"), 5950),
        true,
        &ProxyMode::System,
    );
    assert_eq!(typed.port, 5950);
    assert_eq!(typed.settings.username.as_deref(), Some("alice"));
}

#[test]
fn a_quick_connect_never_takes_a_credential_or_jump_host_from_the_profile() {
    let data = Data::new();
    let jump = jump_host("bastion");
    data.save(&jump);
    data.default_profile(|profile| {
        profile.login.credential = Some(CredentialRef::random().into());
        profile.connect_through.connect_through =
            Some(ProxyChoice::Via(ProxyRef::Session(jump.id)));
    });

    let target = quick(&data, &quick_request(None, 5900), true, &ProxyMode::System);

    assert_eq!(target.credential, None);
    assert_eq!(target.inherited_login, None);
    assert!(target.chain.is_none(), "no jump host");
    let proxied = quick(&data, &quick_request(None, 5900), true, &app_proxy());
    assert!(proxied.route().contains("app-proxy"));
}

#[test]
fn the_cleartext_opt_in_gives_a_quick_connect_the_profile_login_marked_as_inherited() {
    let data = Data::new();
    let credential = CredentialRef::random();
    let set = |profile: &mut VncProtocolProfile, opt_in: bool| {
        profile.login.credential = Some(credential.into());
        profile.login.user_name = Some("viewer".into());
        profile.cleartext.allow_cleartext_credential = Some(opt_in);
    };

    data.default_profile(|profile| set(profile, true));
    let allowed = quick(&data, &quick_request(None, 5900), true, &ProxyMode::System);
    assert_eq!(allowed.credential, Some(credential));
    assert_eq!(allowed.settings.username.as_deref(), Some("viewer"));
    let inherited = allowed.inherited_login.as_ref().expect("inherited");
    assert!(
        matches!(inherited.login.from, FieldSource::DefaultProfile { .. }),
        "{inherited:?}"
    );
    assert!(
        matches!(inherited.verdict, Verdict::UseUnencrypted { .. }),
        "Auto may negotiate a type that does not check the server: {inherited:?}"
    );

    let typed = quick(
        &data,
        &quick_request(Some("alice"), 5900),
        true,
        &ProxyMode::System,
    );
    assert_eq!(typed.credential, Some(credential));
    assert_eq!(
        typed.settings.username.as_deref(),
        Some("alice"),
        "a typed name wins"
    );

    data.default_profile(|profile| set(profile, false));
    let withheld = quick(&data, &quick_request(None, 5900), true, &ProxyMode::System);
    assert_eq!(withheld.credential, None);
    assert_eq!(withheld.settings.username, None);
    assert_eq!(withheld.inherited_login, None);
}

#[test]
fn the_action_bar_flag_of_a_tab_is_the_resolved_unit() {
    let data = Data::new();
    let session = bare("kvm.lan");
    data.save_bare(&session);
    let flag = |data: &Data, session: &Session| {
        data.target(session, false, &ProxyMode::System)
            .expect("connectable")
            .action_bar
    };
    assert!(flag(&data, &session), "nothing sets it: the built-in");

    data.default_profile(|profile| profile.remote_desktop.action_bar = Some(false));
    assert!(!flag(&data, &session));

    let mut own = bare("own.lan");
    if let ProtocolConfig::Vnc(vnc) = &mut own.protocol {
        vnc.action_bar = Some(true);
    }
    data.save_bare(&own);
    assert!(flag(&data, &own), "the session wins");

    let target = quick(&data, &quick_request(None, 5900), false, &ProxyMode::System);
    assert!(!target.action_bar);
}

#[test]
fn a_profile_credential_is_withheld_from_security_that_does_not_check_the_server() {
    let data = Data::new();
    let set = |profile: &mut VncProtocolProfile, security, opt_in| {
        profile.login.credential = Some(data.credential.into());
        profile.login.user_name = Some("viewer".into());
        profile.vnc.security = Some(security);
        profile.cleartext.allow_cleartext_credential = opt_in;
    };
    let session = bare("kvm.lan");
    data.save_bare(&session);
    let target = || {
        data.target(&session, false, &ProxyMode::System)
            .expect("connectable")
    };

    data.default_profile(|profile| set(profile, VncSecurityPreference::Auto, None));
    let withheld = target();
    assert_eq!(withheld.credential, None);
    assert_eq!(withheld.settings.username, None);
    let inherited = withheld.inherited_login.as_ref().expect("inherited");
    assert_eq!(inherited.verdict, Verdict::Withhold);
    assert_eq!(
        inherited.notice().map(|notice| notice.text()),
        Some(strings::inherited_login_withheld("Default (Lab)"))
    );

    data.default_profile(|profile| set(profile, VncSecurityPreference::Auto, Some(true)));
    let opted = target();
    assert_eq!(opted.credential, Some(data.credential));
    assert_eq!(opted.settings.username.as_deref(), Some("viewer"));
    let inherited = opted.inherited_login.as_ref().expect("inherited");
    assert!(matches!(inherited.verdict, Verdict::UseUnencrypted { .. }));

    // The session turning the opt-in off overrides the profile, and on overrides it the other
    // way.
    let mut off = bare("kvm.lan");
    if let ProtocolConfig::Vnc(config) = &mut off.protocol {
        config.allow_cleartext_credential = Some(false);
    }
    data.save_bare(&off);
    let off_target = data
        .target(&off, false, &ProxyMode::System)
        .expect("connectable");
    assert_eq!(off_target.credential, None);
    data.default_profile(|profile| set(profile, VncSecurityPreference::Auto, None));
    let mut on = bare("kvm.lan");
    if let ProtocolConfig::Vnc(config) = &mut on.protocol {
        config.allow_cleartext_credential = Some(true);
    }
    data.save_bare(&on);
    let on_target = data
        .target(&on, false, &ProxyMode::System)
        .expect("connectable");
    assert_eq!(on_target.credential, Some(data.credential));
    assert!(matches!(
        on_target.inherited_login.as_ref().map(|used| &used.verdict),
        Some(Verdict::UseUnencrypted {
            allowed_by: FieldSource::Session
        })
    ));

    for security in [VncSecurityPreference::VeNCrypt, VncSecurityPreference::Ra2] {
        data.default_profile(|profile| set(profile, security, None));
        let checked = target();
        assert_eq!(checked.credential, Some(data.credential), "{security:?}");
        assert_eq!(
            checked.inherited_login.as_ref().map(|used| &used.verdict),
            Some(&Verdict::Use),
            "{security:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connect_says_once_why_an_inherited_credential_was_withheld() {
    let data = Data::new();
    let (server, _closed) = fake_vnc_server().await;
    data.default_profile(|profile| {
        profile.endpoint.port = Some(server.port());
        profile.login.credential = Some(data.credential.into());
    });
    let session = bare("127.0.0.1");
    data.save_bare(&session);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let _hub = vnc.hub_rx.take();

    let _ = vnc
        .connect_saved(session.id, &env, &mut windows)
        .expect("VNC");

    assert_eq!(
        vnc.prompts.notices(),
        [strings::inherited_login_withheld("Default (Lab)").as_str()]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_identity_question_names_the_inherited_credential_it_will_sign_in_with() {
    let data = Data::new();
    let closed = ClosedPort::reserve();
    data.default_profile(|profile| {
        profile.endpoint.port = Some(closed.port());
        profile.login.credential = Some(data.credential.into());
        profile.vnc.security = Some(VncSecurityPreference::VeNCrypt);
    });
    let session = bare("127.0.0.1");
    data.save_bare(&session);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let _hub = vnc.hub_rx.take();
    let _ = vnc
        .connect_saved(session.id, &env, &mut windows)
        .expect("VNC");
    let tab = only_tab(&windows);
    assert!(
        vnc.prompts.notices().is_empty(),
        "the server is checked first"
    );

    let (_, _answer) = ask_identity(&mut vnc, &mut windows, tab, 1, None);

    assert_eq!(
        vnc.prompts.identity_sign_ins(),
        [Some(
            strings::inherited_sign_in_note(true, "Default (Lab)").as_str()
        )]
    );
}

fn tab_action_bar(windows: &mut WindowModes, tab: TabId) -> bool {
    let (_, vnc) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
    vnc.action_bar()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saving_the_vnc_default_updates_the_action_bar_and_title_of_the_open_tabs_that_inherit_it()
{
    use transitus_core::model::RdpProtocolProfile;

    let data = Data::new();
    let (addr, _closed) = fake_vnc_server().await;
    let session = vnc_session("desktop", addr.port(), Some(data.credential));
    data.save(&session);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let _hub = vnc.hub_rx.take();
    let _ = vnc
        .connect_saved(session.id, &env, &mut windows)
        .expect("VNC");
    let tab = only_tab(&windows);
    assert!(tab_action_bar(&mut windows, tab));
    assert_eq!(label_of(&windows, tab).0, "desktop");

    let mut other = RdpProtocolProfile::empty("Lab".into());
    other.remote_desktop.action_bar = Some(false);
    let mut rdp = Profiles::<RdpProtocolProfile>::open(data.dir.path()).expect("profiles");
    rdp.store.save(&other).expect("save");
    rdp.set_default(Some(other.id)).expect("default");
    vnc.reapply_profiles(&env, &mut windows);
    assert!(
        tab_action_bar(&mut windows, tab),
        "an RDP profile is not a VNC profile"
    );

    data.default_profile(|profile| {
        profile.remote_desktop.action_bar = Some(false);
        profile.tab_title.tab_title = TabTitle {
            mode: TabTitleMode::Template,
            template: "{protocol}://{host}".into(),
        };
    });
    vnc.reapply_profiles(&env, &mut windows);
    assert!(!tab_action_bar(&mut windows, tab));
    assert_eq!(label_of(&windows, tab).0, "vnc://127.0.0.1");

    Profiles::<VncProtocolProfile>::open(data.dir.path())
        .expect("profiles")
        .set_default(None)
        .expect("no default");
    vnc.reapply_profiles(&env, &mut windows);
    assert!(tab_action_bar(&mut windows, tab), "the built-in");
    assert_eq!(label_of(&windows, tab).0, "desktop");
}

#[test]
fn a_vault_that_cannot_be_opened_stops_a_tagged_session() {
    let data = Data::new();
    let slot = crate::session_lock::VaultSlot::default();
    slot.mark_unopened();
    let mut tagged = bare("tagged");
    tagged.tags = vec!["lab".to_owned()];
    data.save_bare(&tagged);

    let target = ProfileInputs::with_vault(slot)
        .saved_target::<VncTarget>(Some(data.dir.path()), tagged.id, &ProxyMode::System, false)
        .expect("a VNC session");

    assert_eq!(target.expect_err("refused"), strings::VAULT_TAGS_UNREADABLE);
}
