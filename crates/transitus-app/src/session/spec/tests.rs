use std::collections::HashMap;
use std::time::Duration;

use transitus_core::model::{
    DataBits, FlowControl, FolderId, FtpSecurity, Parity, ProfileChoice, ProxyRef, SocksVersion,
    SshSessionConfig, SshSessionOptions, StopBits, TerminalSettings,
};
use transitus_core::settings::{ProxyConfig, ProxyKind};

use super::*;

fn ssh_session(name: &str, proxy: Option<ProxyRef>) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: format!("{name}.lan"),
            port: Some(22),
            auth_method: Some(SshAuthMethod::Password),
            algorithm_profile: None,
            credential: None,
            proxy: proxy.map(Into::into),
            transfer_mode: Some(transitus_core::model::TransferMode::default()),
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

fn store(sessions: &[&Session]) -> HashMap<SessionId, Session> {
    sessions.iter().map(|s| (s.id, (*s).clone())).collect()
}

#[test]
fn a_top_level_session_has_no_folder_for_its_tab_title() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut session = ssh_session("sw", None);
    let folder = Folder {
        id: session.folder.expect("in a folder"),
        name: "Lab".into(),
        parent: None,
        schema_version: Folder::SCHEMA_VERSION,
        order: None,
    };
    TypedStore::<Folder>::open(dir.path(), FOLDER_BACKUPS)
        .expect("folder store")
        .save(&folder)
        .expect("save");
    session.terminal.tab_title = TabTitle {
        mode: transitus_core::tab_title::TabTitleMode::Template,
        template: "{folder}".into(),
    };
    assert_eq!(
        folder_for_title(dir.path(), &session).as_deref(),
        Some("Lab")
    );

    session.folder = None;

    assert_eq!(folder_for_title(dir.path(), &session), None);
}

#[test]
fn a_tab_key_of_any_protocol_names_its_saved_session_and_a_quick_key_none() {
    let id = SessionId::random();
    let saved = [
        SessionKey::Saved(id).to_string(),
        RdpKey::Saved(id).to_string(),
        VncKey::Saved(id).to_string(),
    ];
    for key in saved {
        assert_eq!(saved_session_id(&key), Some(id), "{key}");
    }

    let quick = [
        SessionKey::Quick(QuickConnect {
            protocol: QuickProtocol::Ssh,
            username: None,
            host: "host".into(),
            port: 22,
            port_typed: true,
        })
        .to_string(),
        RdpKey::Quick {
            host: "host".into(),
            port: 3389,
            username: None,
        }
        .to_string(),
        VncKey::Quick {
            host: "host".into(),
            port: 5900,
            username: Some("me".into()),
        }
        .to_string(),
        String::new(),
        "not a key".to_owned(),
    ];
    for key in quick {
        assert_eq!(saved_session_id(&key), None, "{key:?}");
    }
}

#[test]
fn a_saved_ssh_session_needs_a_username_and_connects_directly() {
    let session = ssh_session("core", None);
    let spec = ConnectSpec::from_session(
        &session,
        &crate::session::spec::no_profiles(),
        &store(&[&session]),
        &ProxyMode::System,
        false,
    )
    .unwrap();

    assert_eq!(spec.protocol(), Protocol::Ssh);
    assert!(spec.needs_username());
    assert_eq!(spec.route(), None);
    assert_eq!(
        spec.connect_timeout(),
        Some(Duration::from_secs(5)),
        "one attempt's limit, the sign-in has its own"
    );
    assert_eq!(spec.connect_attempts(), Some(ConnectAttemptsSettings::SSH));
    let spec = spec.with_username("alice");
    assert!(!spec.needs_username());
    assert_eq!(spec.endpoint(), "alice@core.lan:22");
    assert_eq!(spec.key, SessionKey::Saved(session.id));
    assert_eq!(spec.title, "core");
}

#[test]
fn a_saved_login_name_of_an_ssh_sftp_or_scp_session_skips_the_username_prompt() {
    let mut session = ssh_session("core", None);
    let protocols = [
        ProtocolConfig::Ssh,
        ProtocolConfig::Sftp,
        ProtocolConfig::Scp,
    ];
    for wrap in protocols {
        let mut config = session.protocol.ssh().unwrap().clone();
        config.username = Some("  deploy ".into());
        session.protocol = wrap(config.clone());
        let spec = ConnectSpec::from_session(
            &session,
            &crate::session::spec::no_profiles(),
            &store(&[&session]),
            &ProxyMode::System,
            false,
        )
        .unwrap();
        assert!(!spec.needs_username());
        assert_eq!(spec.username(), Some("deploy"));
        assert_eq!(spec.endpoint(), "deploy@core.lan:22");

        for blank in [None, Some(String::new()), Some("   ".into())] {
            config.username = blank;
            session.protocol = wrap(config.clone());
            let spec = ConnectSpec::from_session(
                &session,
                &crate::session::spec::no_profiles(),
                &store(&[&session]),
                &ProxyMode::System,
                false,
            )
            .unwrap();
            assert!(spec.needs_username(), "no saved name keeps the prompt");
        }
    }
}
#[test]
fn the_terminal_settings_of_a_saved_session_reach_the_spec() {
    let mut session = ssh_session("core", None);
    session.terminal = TerminalSettings {
        color_profile: Some(ProfileChoice::Use(
            transitus_core::model::ColorProfileId::random(),
        )),
        logging: transitus_core::model::SessionLogging::On,
        ..TerminalSettings::default()
    };

    let spec = ConnectSpec::from_session(
        &session,
        &crate::session::spec::no_profiles(),
        &store(&[&session]),
        &ProxyMode::System,
        false,
    )
    .unwrap();

    assert_eq!(
        spec.terminal,
        TerminalSettings {
            color_profile: session.terminal.color_profile,
            highlight_profile: Some(ProfileChoice::Off),
            keepalive_profile: Some(ProfileChoice::Off),
            key_mapping_profile: Some(ProfileChoice::Use(
                transitus_core::model::KeyMappingProfileId::BUILTIN_DEFAULT,
            )),
            logging: transitus_core::model::SessionLogging::On,
            copy_on_select: Some(true),
            confirm_multiline_paste: Some(true),
            alternate_scroll: Some(true),
            cursor_blink: Some(true),
            text_blink: Some(true),
            scrollback_lines: Some(10_000),
            word_delimiters: transitus_core::model::WordDelimiters::builtin(),
            font_family: transitus_core::model::FontFamily::default(),
            font_size: Some(14.0),
            line_height: Some(1.0),
            letter_spacing: Some(0.0),
            bold_is_bright: Some(false),
            bold_uses_bold_weight: Some(true),
            tab_title: TabTitle::app_default(),
            scripts_read_blocked: false,
        },
        "the session's own choices, every other unit resolved (no default profiles here)"
    );
}

fn ssh_target(spec: &ConnectSpec) -> &SshTarget {
    match &spec.target {
        Target::Ssh(ssh) => ssh,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_ssh_options_of_a_saved_session_reach_the_spec_under_a_loopback_policy() {
    let mut session = ssh_session("core", None);
    let options = SshSessionOptions {
        agent_forwarding: Some(true),
        delegate_credentials: Some(true),
        forwards: Some(vec![transitus_core::model::PortForwardSpec::Dynamic {
            bind_addr: "127.0.0.1".into(),
            bind_port: 1080,
            allow_non_loopback_bind: false,
            socks_auth_required: false,
            credential: None,
        }]),
        ..SshSessionOptions::default()
    };
    if let ProtocolConfig::Ssh(ssh) = &mut session.protocol {
        ssh.options = options.clone();
    }

    let spec = ConnectSpec::from_session(
        &session,
        &crate::session::spec::no_profiles(),
        &store(&[&session]),
        &ProxyMode::System,
        false,
    )
    .unwrap();
    assert_eq!(ssh_target(&spec).options, options.effective());
    assert_eq!(
        ssh_target(&spec).forward_policy,
        ForwardPolicy::LOOPBACK_ONLY
    );

    let spec = spec.with_forward_policy(ForwardPolicy::DISABLED);
    assert_eq!(ssh_target(&spec).forward_policy, ForwardPolicy::DISABLED);

    let quick = ConnectSpec::quick(
        &QuickConnect {
            protocol: QuickProtocol::Ssh,
            username: None,
            host: "h".into(),
            port: 22,
            port_typed: true,
        },
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .unwrap();
    assert_eq!(ssh_target(&quick).options, SshOptionSettings::default());
}

#[test]
fn the_forwarding_gate_strips_what_it_forbids_from_the_options_and_names_it() {
    let mut session = ssh_session("core", None);
    let options = SshSessionOptions {
        agent_forwarding: Some(true),
        forwards: Some(vec![transitus_core::model::PortForwardSpec::Dynamic {
            bind_addr: "127.0.0.1".into(),
            bind_port: 1080,
            allow_non_loopback_bind: false,
            socks_auth_required: false,
            credential: None,
        }]),
        delegate_credentials: Some(true),
        ..SshSessionOptions::default()
    };
    if let ProtocolConfig::Ssh(ssh) = &mut session.protocol {
        ssh.options = options.clone();
    }
    let spec = ConnectSpec::from_session(
        &session,
        &crate::session::spec::no_profiles(),
        &store(&[&session]),
        &ProxyMode::System,
        false,
    )
    .unwrap();

    let open = spec
        .clone()
        .with_forwarding_gate(&SshForwardingGate::default());
    assert_eq!(ssh_target(&open).options, options.effective());
    assert!(ssh_target(&open).denied.is_empty());
    assert_eq!(ssh_target(&open).agent_forwarding_off_by(), None);

    let gate = SshForwardingGate {
        port_forwarding: false,
        agent: false,
        ..SshForwardingGate::default()
    };
    let closed = spec.with_forwarding_gate(&gate);
    let target = ssh_target(&closed);
    assert!(target.options.forwards.is_empty() && !target.options.agent_forwarding);
    assert!(
        target.options.delegate_credentials,
        "unrelated options stay"
    );
    assert_eq!(
        target.denied,
        [
            ForwardingFeature::PortForwarding,
            ForwardingFeature::AgentForwarding
        ]
    );
    assert_eq!(
        target.agent_forwarding_off_by(),
        Some(Restriction::admin(RestrictedSetting::AgentForwarding)),
        "the administrator took it out"
    );
    let mut session_off = ssh_target(&open).clone();
    session_off.options.agent_forwarding = false;
    assert_eq!(
        session_off.agent_forwarding_off_by(),
        Some(Restriction::session(RestrictedSetting::AgentForwarding)),
        "the session does not turn it on"
    );
    let again = closed.clone().with_forwarding_gate(&gate);
    assert_eq!(
        ssh_target(&again).denied,
        target.denied,
        "a spec gated again (after a username prompt) keeps its notices"
    );
}

/// A frozen session file of the shape the previous build writes.
fn v1_session(stem: &str) -> Session {
    let dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../transitus-core/tests/fixtures/sessions_v1");
    let text = std::fs::read_to_string(dir.join(format!("{stem}.toml"))).expect("fixture");
    toml::from_str(&text).expect("a v1 session")
}

fn v1_spec(stem: &str) -> ConnectSpec {
    ConnectSpec::from_session(
        &v1_session(stem),
        &crate::session::spec::no_profiles(),
        &store(&[]),
        &ProxyMode::System,
        true,
    )
    .expect("a spec")
}

fn fixture_id(n: u128) -> uuid::Uuid {
    uuid::Uuid::from_u128(0x7a3c_0000_0000_4000_8000_0000_0000_0000 + n)
}

#[test]
fn a_v1_ssh_file_connects_with_the_values_it_stores() {
    use transitus_core::model::{
        ColorProfileId, HighlightProfileId, InlineAlgorithms, KeepaliveProfileId, PortForwardSpec,
        SessionLogging, SmartCardKeyChoice, X11Mode, X11Settings,
    };
    use transitus_core::tab_title::TabTitleMode;

    let spec = v1_spec("ssh-full");
    let ssh = ssh_target(&spec);
    assert_eq!((ssh.host.as_str(), ssh.port), ("10.0.0.1", 2222));
    assert_eq!(ssh.username.as_deref(), Some("admin"));
    assert_eq!(ssh.auth_method, SshAuthMethod::PublicKey);
    assert_eq!(ssh.credential, Some(CredentialRef(fixture_id(106))));
    assert_eq!(
        ssh.algorithm_profile,
        None,
        "the stored profile {:?} gives way to the custom set, the session's algorithms unit",
        SshConfigProfileId(fixture_id(105))
    );
    assert_eq!(ssh.transfer_mode, TransferMode::SftpWithScpFallback);
    assert_eq!(ssh.options.forwards.len(), 3);
    assert!(matches!(
        ssh.options.forwards[2],
        PortForwardSpec::Dynamic {
            socks_auth_required: true,
            ..
        }
    ));
    assert!(ssh.options.agent_forwarding);
    assert_eq!(
        ssh.options.x11,
        X11Settings {
            mode: X11Mode::Untrusted,
            screen: 1,
            display_override: Some("localhost:10.0".into()),
        }
    );
    assert_eq!(
        ssh.options.algorithm_override,
        Some(InlineAlgorithms {
            kex: vec!["curve25519-sha256".into()],
            ciphers: vec!["chacha20-poly1305@openssh.com".into()],
            ..InlineAlgorithms::default()
        })
    );
    assert!(ssh.options.delegate_credentials);
    assert_eq!(
        ssh.options.smartcard_key,
        Some(SmartCardKeyChoice {
            token_label: Some("PIV".into()),
            key_id: Some("01".into()),
            ..SmartCardKeyChoice::default()
        })
    );
    assert_eq!(
        spec.terminal.color_profile,
        Some(ProfileChoice::Use(ColorProfileId(fixture_id(102))))
    );
    assert_eq!(
        spec.terminal.highlight_profile,
        Some(ProfileChoice::Use(HighlightProfileId(fixture_id(103))))
    );
    assert_eq!(
        spec.terminal.keepalive_profile,
        Some(ProfileChoice::Use(KeepaliveProfileId(fixture_id(104))))
    );
    assert_eq!(spec.terminal.logging, SessionLogging::On);
    assert_eq!(spec.terminal.tab_title.mode, TabTitleMode::Template);

    let minimal = v1_spec("ssh-minimal");
    let ssh = ssh_target(&minimal);
    assert_eq!(ssh.auth_method, SshAuthMethod::Password);
    assert_eq!(ssh.transfer_mode, TransferMode::Sftp);
    assert!(ssh.options.forwards.is_empty() && !ssh.options.agent_forwarding);
    assert!(!ssh.options.delegate_credentials && ssh.options.x11.mode == X11Mode::Off);
    assert_eq!(
        minimal.terminal.logging,
        SessionLogging::Off,
        "resolved from the default setting"
    );
    assert_eq!(
        minimal.terminal.color_profile,
        Some(ProfileChoice::Off),
        "no default color profile"
    );

    let agent = v1_spec("ssh-agent-only");
    let ssh = ssh_target(&agent);
    assert_eq!(ssh.auth_method, SshAuthMethod::Agent);
    assert!(ssh.options.agent_forwarding && !ssh.options.delegate_credentials);
}

#[test]
fn v1_file_sessions_connect_with_the_values_they_store() {
    let sftp = v1_spec("sftp");
    assert_eq!(sftp.files, Some(FileProtocol::Sftp));
    let ssh = ssh_target(&sftp);
    assert_eq!(ssh.auth_method, SshAuthMethod::Agent);
    assert_eq!(ssh.username.as_deref(), Some("deploy"));
    assert_eq!(ssh.transfer_mode, TransferMode::Sftp);

    let scp = v1_spec("scp");
    assert_eq!(scp.files, Some(FileProtocol::Scp));
    let ssh = ssh_target(&scp);
    assert_eq!(ssh.auth_method, SshAuthMethod::KeyboardInteractive);
    assert_eq!(ssh.transfer_mode, TransferMode::Scp);

    for (stem, security, port, passive) in [
        ("ftp-plain", FtpSecurity::Plain, 21, true),
        ("ftp-explicit", FtpSecurity::ExplicitTls, 2121, false),
        ("ftp-implicit", FtpSecurity::ImplicitTls, 990, true),
        ("ftp-implicit-no-port", FtpSecurity::ImplicitTls, 990, true),
    ] {
        let spec = v1_spec(stem);
        let Target::Ftp(ftp) = &spec.target else {
            panic!("{stem}: {spec:?}");
        };
        let settings = ftp.config.settings();
        assert_eq!(settings.security, security, "{stem}");
        assert_eq!(ftp.config.dial_port(), port, "{stem}");
        assert_eq!(settings.passive, passive, "{stem}");
        assert_eq!(ftp.config.username.as_deref(), Some("upload"), "{stem}");
    }
}

#[test]
fn a_session_that_never_stored_the_auth_method_or_terminal_type_gets_the_new_baselines() {
    let mut ssh = ssh_session("core", None);
    if let Some(config) = ssh.protocol.ssh_mut() {
        config.auth_method = None;
        config.transfer_mode = None;
    }
    let spec = ConnectSpec::from_session(
        &ssh,
        &crate::session::spec::no_profiles(),
        &store(&[]),
        &ProxyMode::System,
        false,
    )
    .expect("ssh");
    assert_eq!(ssh_target(&spec).auth_method, SshAuthMethod::PublicKey);
    assert_eq!(ssh_target(&spec).transfer_mode, TransferMode::Sftp);

    let telnet = Session {
        protocol: ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "switch.lan".into(),
            port: Some(23),
            terminal_type: None,
            credential: None,
            proxy: None,
            allow_cleartext_credential: None,
        }),
        ..ssh
    };
    let spec = ConnectSpec::from_session(
        &telnet,
        &crate::session::spec::no_profiles(),
        &store(&[]),
        &ProxyMode::System,
        false,
    )
    .expect("telnet");
    let Target::Telnet { config, .. } = &spec.target else {
        panic!("{spec:?}");
    };
    assert_eq!(config.terminal_type.as_deref(), Some("xterm-256color"));
}

#[test]
fn v1_telnet_and_serial_files_connect_with_the_values_they_store() {
    for (stem, terminal_type) in [("telnet", "vt100"), ("telnet-xterm", "xterm")] {
        let spec = v1_spec(stem);
        let Target::Telnet { config, .. } = &spec.target else {
            panic!("{stem}: {spec:?}");
        };
        assert_eq!(config.settings().terminal_type, terminal_type, "{stem}");
    }
    let telnet = v1_spec("telnet");
    assert_eq!(
        telnet.terminal.logging,
        transitus_core::model::SessionLogging::Off
    );
    assert_eq!(
        telnet.terminal.tab_title.mode,
        transitus_core::tab_title::TabTitleMode::Name,
        "the built-in title, resolved"
    );

    let spec = v1_spec("serial");
    let Target::Serial(serial) = &spec.target else {
        panic!("{spec:?}");
    };
    assert_eq!(serial.port, "COM3");
    let line = serial.line();
    assert_eq!(
        (
            line.baud_rate,
            line.data_bits,
            line.parity,
            line.stop_bits,
            line.flow_control
        ),
        (
            9600,
            DataBits::Seven,
            Parity::Even,
            StopBits::Two,
            FlowControl::Hardware
        )
    );
}

/// Whether `chain` goes through the frozen jump host `bastion` exactly when `via_bastion`.
fn routed_via_bastion(chain: Option<&ProxyChain>, via_bastion: bool, stem: &str) {
    let route = chain.map(ProxyChain::describe);
    assert_eq!(
        route
            .as_deref()
            .is_some_and(|route| route.starts_with("bastion -> ")),
        via_bastion,
        "{stem}: {route:?}"
    );
    assert_eq!(route.is_some(), via_bastion, "{stem}");
}

/// The targets of the frozen RDP files, with the jump host (`bastion`) one of them names.
#[test]
fn v1_rdp_files_connect_with_the_values_they_store() {
    use transitus_core::model::{
        ClipboardSharing, RdpChannelGate, RdpChannelSettings, RdpDriveShare, RdpMonitorChoice,
        RdpSecurity, RdpSmartCardShare,
    };
    use transitus_core::tab_title::TabTitle;

    use crate::rdp_session::{RdpKey, RdpTarget};

    let bastion = v1_session("ssh-agent-only");
    let expected =
        |n, name: &str, host: &str, port, security, credential: Option<u128>| RdpTarget {
            key: RdpKey::Saved(SessionId(fixture_id(n))),
            title: name.into(),
            host: host.into(),
            port,
            security,
            credential: credential.map(|n| CredentialRef(fixture_id(n))),
            scale_percent: None,
            connect: transitus_core::model::ConnectAttemptsSettings::RDP,
            chain: None,
            tab_title: TabTitle::default(),
            folder: None,
            action_bar: true,
            bar_position: Default::default(),
            inherited_login: None,
            gateway: None,
            one_time: None,
        };
    let cases = [
        (
            "rdp",
            RdpTarget {
                scale_percent: Some(150),
                // A stored 0 (reconnecting off) reads as one attempt.
                connect: transitus_core::model::ConnectAttemptsSettings {
                    attempts: 1,
                    ..transitus_core::model::ConnectAttemptsSettings::RDP
                },
                ..expected(
                    9,
                    "desktop",
                    "desktop.example",
                    3390,
                    RdpSecurity::TlsOnly,
                    Some(113),
                )
            },
            true,
            RdpChannelSettings {
                clipboard: ClipboardSharing::ToRemote,
                drive: Some(RdpDriveShare {
                    read_only: true,
                    ..RdpDriveShare::new("C:/share")
                }),
                smartcard: Some(RdpSmartCardShare {
                    reader: "Reader 0".into(),
                    sign_in_without_nla: true,
                }),
                ..RdpChannelSettings::default()
            },
            RdpMonitorChoice {
                on_monitors: true,
                left_out: ["DISPLAY2".to_owned()].into(),
                span: true,
            },
        ),
        (
            "rdp-default",
            expected(
                14,
                "terminal-server",
                "ts.example",
                3389,
                RdpSecurity::Nla,
                None,
            ),
            false,
            RdpChannelSettings::default(),
            RdpMonitorChoice::default(),
        ),
        (
            "rdp-shares",
            RdpTarget {
                scale_percent: Some(125),
                connect: transitus_core::model::ConnectAttemptsSettings {
                    attempts: 3,
                    ..transitus_core::model::ConnectAttemptsSettings::RDP
                },
                ..expected(
                    15,
                    "build-host",
                    "build.example",
                    3389,
                    RdpSecurity::Nla,
                    Some(115),
                )
            },
            false,
            RdpChannelSettings {
                clipboard: ClipboardSharing::Off,
                drive: Some(RdpDriveShare::new("D:/exchange")),
                smartcard: Some(RdpSmartCardShare {
                    reader: "Reader 1".into(),
                    sign_in_without_nla: false,
                }),
                ..RdpChannelSettings::default()
            },
            RdpMonitorChoice::default(),
        ),
    ];
    for (stem, wanted, via_bastion, channels, monitors) in cases {
        let session = v1_session(stem);
        let target = RdpTarget::from_session(
            &session,
            &store(&[&bastion, &session]),
            &ProxyMode::System,
            false,
        )
        .expect("RDP")
        .expect("connectable");
        routed_via_bastion(target.chain.as_deref(), via_bastion, stem);
        assert_eq!(
            RdpTarget {
                chain: None,
                ..target
            },
            wanted,
            "{stem}"
        );
        let settings = session.protocol.rdp().expect("RDP");
        assert_eq!(settings.channels(), channels, "{stem}");
        assert_eq!(
            RdpChannelGate::default().apply(&settings.channels()),
            channels,
            "{stem}"
        );
        assert_eq!(settings.monitors, monitors, "{stem}");
    }
}

/// The targets of the frozen VNC files: every security preference, view only and both
/// clipboard directions.
#[test]
fn v1_vnc_files_connect_with_the_values_they_store() {
    use transitus_core::model::{
        VncClipboard, VncDisplaySettings, VncScaleMode, VncSecurityPreference,
    };
    use transitus_core::tab_title::TabTitle;

    use crate::vnc::VncKey;
    use crate::vnc::connect::VncTarget;

    let bastion = v1_session("ssh-agent-only");
    let target = |n, name: &str, port, settings, credential: Option<u128>| VncTarget {
        key: VncKey::Saved(SessionId(fixture_id(n))),
        title: name.into(),
        host: format!("{name}.example"),
        port,
        settings,
        credential: credential.map(|n| CredentialRef(fixture_id(n))),
        chain: None,
        tab_title: TabTitle::default(),
        folder: None,
        action_bar: true,
        connect: transitus_core::model::ConnectAttemptsSettings::VNC,
        inherited_login: None,
        one_time: None,
    };
    let mut cases = vec![
        (
            "vnc",
            VncTarget {
                title: "kiosk".into(),
                host: "kiosk.example".into(),
                ..target(
                    10,
                    "vnc",
                    5901,
                    VncDisplaySettings {
                        security: VncSecurityPreference::VeNCrypt,
                        allow_plaintext_credentials: true,
                        username: Some("viewer".into()),
                        view_only: true,
                        scale: VncScaleMode::Fit,
                        clipboard: VncClipboard::Both,
                    },
                    Some(114),
                )
            },
            false,
        ),
        (
            "vnc-default",
            target(16, "lab-vnc", 5900, VncDisplaySettings::default(), None),
            false,
        ),
    ];
    for (n, stem, security) in [
        (17, "vnc-security-none", VncSecurityPreference::None),
        (18, "vnc-security-vncauth", VncSecurityPreference::VncAuth),
        (19, "vnc-security-tight", VncSecurityPreference::Tight),
        (20, "vnc-security-ra2", VncSecurityPreference::Ra2),
        (21, "vnc-security-ard", VncSecurityPreference::Ard),
    ] {
        let settings = VncDisplaySettings {
            security,
            scale: VncScaleMode::Actual,
            clipboard: VncClipboard::FromRemote,
            ..VncDisplaySettings::default()
        };
        cases.push((stem, target(n, stem, 5900, settings, Some(n + 100)), true));
    }
    for (stem, wanted, via_bastion) in cases {
        let session = v1_session(stem);
        let resolved = VncTarget::from_session(
            &session,
            &store(&[&bastion, &session]),
            &ProxyMode::System,
            false,
        )
        .expect("VNC")
        .expect("connectable");
        routed_via_bastion(resolved.chain.as_ref(), via_bastion, stem);
        assert_eq!(
            VncTarget {
                chain: None,
                ..resolved
            },
            wanted,
            "{stem}"
        );
    }
}

/// A hop as dialled: endpoint, credential and user name.
type Hop = (String, u16, Option<CredentialRef>, Option<String>);

/// Every hop, then the destination's endpoint.
fn chain_parts(chain: &ProxyChain) -> (Vec<Hop>, (String, u16)) {
    let hops = chain
        .hops()
        .iter()
        .map(|hop| match hop {
            JumpHop::Ssh(ssh) => (ssh.host.clone(), ssh.port, ssh.credential, None),
            JumpHop::Proxy(proxy) => (
                proxy.host.clone(),
                proxy.port,
                proxy.credential,
                proxy.username.clone(),
            ),
        })
        .collect();
    let destination = chain.destination();
    (hops, (destination.host.clone(), destination.port))
}

/// The frozen files that connect through a jump session or a proxy dial the same hops, with
/// the same credentials and user names, as the build that wrote them.
#[test]
fn v1_chains_dial_the_hops_they_store() {
    let lab = v1_session("ssh-minimal");
    let bastion = v1_session("ssh-agent-only");
    let jump = Session {
        id: SessionId(fixture_id(107)),
        ..v1_session("ssh-minimal")
    };
    let sessions = [
        "ssh-full",
        "sftp",
        "scp",
        "telnet",
        "telnet-socks",
        "ftp-explicit",
    ]
    .map(v1_session);
    let mut all: Vec<&Session> = vec![&lab, &bastion, &jump];
    all.extend(sessions.iter());
    let lookup = store(&all);
    let credential = |n| Some(CredentialRef(fixture_id(n)));
    let cases: [(&str, Vec<Hop>, (&str, u16)); 5] = [
        (
            "ssh-full",
            vec![("lab.example".into(), 22, None, None)],
            ("10.0.0.1", 2222),
        ),
        (
            "sftp",
            vec![(
                "proxy.example".into(),
                3128,
                credential(110),
                Some("bob".into()),
            )],
            ("files.example", 22),
        ),
        (
            "scp",
            vec![("socks.example".into(), 1080, None, Some("ops".into()))],
            ("router.example", 22),
        ),
        (
            "telnet",
            vec![("lab.example".into(), 22, None, None)],
            ("10.0.0.2", 2323),
        ),
        (
            "telnet-socks",
            vec![(
                "socks.example".into(),
                1080,
                credential(123),
                Some("relay".into()),
            )],
            ("10.0.0.3", 23),
        ),
    ];
    for (stem, hops, (host, port)) in cases {
        let session = &v1_session(stem);
        let chain = session_chain(session, &lookup, &ProxyMode::System, false)
            .expect("a chain")
            .expect("not direct");
        assert_eq!(chain_parts(&chain), (hops, (host.into(), port)), "{stem}");
        assert_eq!(
            network_destination(session),
            Some((host.to_owned(), port)),
            "{stem}"
        );
        let locked = session_chain(session, &lookup, &ProxyMode::System, true).expect("chain");
        assert!(locked.is_none(), "{stem}: a locked proxy drops the own hop");
    }

    let ftp = &sessions[5];
    assert_eq!(
        session_chain(ftp, &lookup, &ProxyMode::System, false).expect("chain"),
        None
    );
    assert_eq!(
        network_destination(ftp),
        Some(("files.example".to_owned(), 2121))
    );
    let Target::Ftp(target) = &v1_spec("ftp-explicit").target else {
        panic!("ftp");
    };
    assert_eq!(
        (target.config.host.as_str(), target.config.dial_port()),
        ("files.example", 2121)
    );
}

#[test]
fn a_locked_proxy_gives_a_jump_session_only_the_app_wide_hop() {
    let bastion = v1_session("ssh-agent-only");
    let rdp = v1_session("rdp");
    let telnet = v1_session("telnet-socks");
    let app_proxy = ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Http,
        host: "proxy.corp".into(),
        port: 8080,
        credential: None,
        username: None,
        socks_version: SocksVersion::V5,
    });
    let lookup = store(&[&bastion, &rdp, &telnet]);
    for (session, destination) in [
        (&rdp, ("desktop.example".to_owned(), 3390)),
        (&telnet, ("10.0.0.3".to_owned(), 23)),
    ] {
        let chain = session_chain(session, &lookup, &app_proxy, true)
            .expect("chain")
            .expect("through the app proxy");
        assert_eq!(
            chain_parts(&chain),
            (
                vec![("proxy.corp".to_owned(), 8080, None, None)],
                destination
            ),
            "{}",
            session.name
        );
    }
}

#[test]
fn a_jump_host_becomes_a_chain() {
    let jump = ssh_session("bastion", None);
    let target = ssh_session("inner", Some(ProxyRef::Session(jump.id)));

    let spec = ConnectSpec::from_session(
        &target,
        &crate::session::spec::no_profiles(),
        &store(&[&jump, &target]),
        &ProxyMode::System,
        false,
    )
    .unwrap();

    assert_eq!(spec.route().as_deref(), Some("bastion -> inner"));
    assert_eq!(
        spec.connect_timeout(),
        None,
        "every hop has budgets of its own"
    );
}

#[test]
fn a_locked_proxy_connects_without_the_jump_host_of_the_session() {
    let jump = ssh_session("bastion", None);
    let target = ssh_session("inner", Some(ProxyRef::Session(jump.id)));
    let sessions = store(&[&jump, &target]);

    let locked = ConnectSpec::from_session(
        &target,
        &crate::session::spec::no_profiles(),
        &sessions,
        &ProxyMode::System,
        true,
    )
    .unwrap();
    let open = ConnectSpec::from_session(
        &target,
        &crate::session::spec::no_profiles(),
        &sessions,
        &ProxyMode::System,
        false,
    )
    .unwrap();

    assert_eq!(locked.route(), None);
    assert_eq!(open.route().as_deref(), Some("bastion -> inner"));
}

#[test]
fn a_locked_proxy_keeps_only_the_app_wide_proxy() {
    let jump = ssh_session("bastion", None);
    let target = ssh_session("inner", Some(ProxyRef::Session(jump.id)));
    let sessions = store(&[&jump, &target]);
    let app_proxy = ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Socks,
        host: "socks.corp".into(),
        port: 1080,
        credential: None,
        username: None,
        socks_version: SocksVersion::V5,
    });

    let locked = ConnectSpec::from_session(
        &target,
        &crate::session::spec::no_profiles(),
        &sessions,
        &app_proxy,
        true,
    )
    .unwrap();
    let open = ConnectSpec::from_session(
        &target,
        &crate::session::spec::no_profiles(),
        &sessions,
        &app_proxy,
        false,
    )
    .unwrap();

    let route = locked.route().expect("through the app proxy");
    assert!(
        route.contains("socks.corp") && !route.contains("bastion"),
        "{route}"
    );
    assert!(open.route().expect("chain").contains("bastion"));
}

#[test]
fn a_quick_connect_dials_the_app_wide_socks_version_and_user_id() {
    let app_proxy = ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Socks,
        host: "socks.corp".into(),
        port: 1080,
        credential: None,
        username: Some("svc".into()),
        socks_version: SocksVersion::V4a,
    });

    let chain = quick_chain("db.corp", 22, &app_proxy)
        .unwrap()
        .expect("through the app proxy");

    let [JumpHop::Proxy(hop)] = chain.hops() else {
        panic!("one proxy hop expected: {:?}", chain.hops());
    };
    assert_eq!(hop.protocol, transitus_ssh::proxy::ProxyProtocol::Socks4a);
    assert_eq!(hop.username.as_deref(), Some("svc"));
}

#[test]
fn a_locked_proxy_hands_out_the_session_with_an_explicit_direct_hop() {
    let jump = ssh_session("bastion", None);
    let target = ssh_session("inner", Some(ProxyRef::Session(jump.id)));
    let sessions = store(&[&jump, &target]);
    let lookup = WithoutOwnProxy {
        inner: &sessions,
        target: target.id,
    };

    let handed = lookup.session(target.id).expect("read").expect("found");
    assert_eq!(
        handed.protocol.proxy_unit().cloned(),
        Some(Some(ProxyChoice::Direct))
    );
    assert_eq!(handed.protocol.proxy(), None);
    let other = lookup.session(jump.id).expect("read").expect("found");
    assert_eq!(other, jump, "only the target loses its hop");
}

#[test]
fn a_locked_proxy_also_ignores_the_jump_host_stored_for_a_telnet_session() {
    let jump = ssh_session("bastion", None);
    let mut target = ssh_session("switch", None);
    target.protocol = ProtocolConfig::Telnet(TelnetSessionConfig {
        connect_timeout_secs: None,
        connect_attempts: None,
        host: "switch.lan".into(),
        port: Some(23),
        terminal_type: Some("xterm".into()),
        credential: None,
        proxy: Some(ProxyRef::Session(jump.id).into()),
        allow_cleartext_credential: None,
    });
    let sessions = store(&[&jump, &target]);

    let locked = ConnectSpec::from_session(
        &target,
        &crate::session::spec::no_profiles(),
        &sessions,
        &ProxyMode::System,
        true,
    )
    .unwrap();
    let open = ConnectSpec::from_session(
        &target,
        &crate::session::spec::no_profiles(),
        &sessions,
        &ProxyMode::System,
        false,
    )
    .unwrap();

    assert_eq!(locked.route(), None);
    assert!(open.route().is_some());
    assert_eq!(locked.connect_timeout(), Some(Duration::from_secs(5)));
    assert_eq!(open.connect_timeout(), None);
    assert_eq!(
        open.connect_attempts(),
        Some(ConnectAttemptsSettings::TELNET),
        "a chain still makes its attempts"
    );
}

#[test]
fn a_chain_cycle_is_refused_before_connecting() {
    let mut a = ssh_session("a", None);
    let b = ssh_session("b", Some(ProxyRef::Session(a.id)));
    if let ProtocolConfig::Ssh(ssh) = &mut a.protocol {
        ssh.proxy = Some(ProxyRef::Session(b.id).into());
    }

    let error = ConnectSpec::from_session(
        &a,
        &crate::session::spec::no_profiles(),
        &store(&[&a, &b]),
        &ProxyMode::System,
        false,
    )
    .expect_err("cycle");

    assert!(matches!(error, SpecError::Chain(text) if text.contains("cycle")));
}

fn serial_config(port: &str) -> ProtocolConfig {
    ProtocolConfig::Serial(SerialSessionConfig {
        port: port.into(),
        baud_rate: Some(9600),
        data_bits: Some(DataBits::Eight),
        parity: Some(Parity::None),
        stop_bits: Some(StopBits::One),
        flow_control: Some(FlowControl::None),
        credential: None,
    })
}

/// `session` saved in a new data directory, and its resolver.
fn saved_in_store(session: &Session) -> (tempfile::TempDir, SavedResolver) {
    let dir = tempfile::tempdir().expect("tempdir");
    TypedStore::<Session>::open(dir.path(), SESSION_BACKUPS)
        .expect("store")
        .save(session)
        .expect("save");
    let resolver =
        SavedResolver::for_key(Some(dir.path()), &session.id.0.to_string()).expect("a saved key");
    (dir, resolver)
}

#[test]
fn the_resolver_reads_only_saved_keys_with_a_data_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let quick = SessionKey::Quick(QuickConnect {
        protocol: QuickProtocol::Telnet,
        username: None,
        host: "switch".into(),
        port: 23,
        port_typed: true,
    });
    let saved = SessionKey::Saved(SessionId::random()).to_string();

    assert_eq!(
        SavedResolver::for_key(Some(dir.path()), &quick.to_string()),
        None
    );
    assert_eq!(SavedResolver::for_key(None, &saved), None);
    assert!(SavedResolver::for_key(Some(dir.path()), &saved).is_some());
}

#[test]
fn the_resolver_reads_the_session_as_it_is_stored_now() {
    let mut session = ssh_session("console", None);
    session.protocol = serial_config("COM3");
    let (dir, resolver) = saved_in_store(&session);

    session.protocol = serial_config("COM7");
    TypedStore::<Session>::open(dir.path(), SESSION_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("edit");

    let saved = resolver.read().expect("readable");
    assert_eq!(saved.session, session);
    assert_eq!(
        saved.serial().map(|serial| serial.port.as_str()),
        Ok("COM7")
    );
}

#[test]
fn the_resolver_says_why_a_session_cannot_be_reconnected() {
    let mut session = ssh_session("console", None);
    session.protocol = serial_config("COM3");
    let (dir, resolver) = saved_in_store(&session);
    let store = TypedStore::<Session>::open(dir.path(), SESSION_BACKUPS).expect("store");

    session.protocol = serial_config("  ");
    store.save(&session).expect("no port");
    assert_eq!(
        resolver.read().expect("readable").serial().err(),
        Some(SavedStop::Invalid(
            crate::strings::SAVED_STOP_NO_SERIAL_PORT
        ))
    );

    session.protocol = ssh_session("console", None).protocol;
    store.save(&session).expect("retyped");
    assert_eq!(
        resolver.read().expect("readable").serial().err(),
        Some(SavedStop::ProtocolChanged("SSH"))
    );

    store.delete(session.id).expect("delete");
    assert_eq!(resolver.read().err(), Some(SavedStop::Gone));
}

#[test]
fn an_unreadable_session_file_is_a_reason_of_its_own() {
    let mut session = ssh_session("console", None);
    session.protocol = serial_config("COM3");
    let (dir, resolver) = saved_in_store(&session);
    let name = format!("{}.toml", session.id.0);
    let file = walkdir(dir.path())
        .into_iter()
        .find(|path| path.file_name().is_some_and(|file| file == name.as_str()))
        .expect("the session's file");
    for backup in walkdir(dir.path()) {
        if backup != file {
            std::fs::remove_file(backup).expect("no backups");
        }
    }
    std::fs::write(&file, "not = [toml").expect("corrupt");

    assert!(matches!(
        resolver.read().err(),
        Some(SavedStop::Unreadable(_))
    ));
    assert!(
        SavedSession::found(dir.path(), session.id).is_none(),
        "the readers that fall back see nothing"
    );
}

/// Every file under `dir`.
fn walkdir(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            files.extend(walkdir(&path));
        } else {
            files.push(path);
        }
    }
    files
}

#[test]
fn a_local_shell_session_is_a_shell_without_network_login_or_limits() {
    let mut shell = ssh_session("shell", None);
    shell.protocol = ProtocolConfig::LocalShell(Default::default());
    let spec = ConnectSpec::from_session(
        &shell,
        &crate::session::spec::no_profiles(),
        &store(&[]),
        &ProxyMode::System,
        false,
    )
    .unwrap();

    assert_eq!(spec.target, Target::LocalShell);
    assert_eq!(spec.protocol(), Protocol::LocalShell);
    assert_eq!(spec.endpoint(), "localhost");
    assert!(!spec.needs_username());
    assert_eq!(spec.username(), None);
    assert_eq!(spec.credential(), None);
    assert_eq!(spec.route(), None);
    assert_eq!(spec.host_port(), None);
    assert_eq!(spec.connect_timeout(), None);
    assert_eq!(spec.connect_attempts(), None);
    let context = spec.title_context();
    assert_eq!(context.protocol, "local");
    assert_eq!(context.host.as_deref(), Some("localhost"));
    assert_eq!(context.port, None);
    assert_eq!(
        context.user,
        Some(default_username()).filter(|n| !n.is_empty())
    );
    assert_eq!(spec.with_username("ignored").username(), None);
}

#[test]
fn only_the_administrator_switch_stops_a_local_shell() {
    let mut shell = ssh_session("shell", None);
    shell.protocol = ProtocolConfig::LocalShell(Default::default());
    let spec = ConnectSpec::from_session(
        &shell,
        &crate::session::spec::no_profiles(),
        &store(&[]),
        &ProxyMode::System,
        false,
    )
    .unwrap();
    let (mut effective, _) = transitus_core::settings::resolve_settings(
        &transitus_core::settings::AdminPolicy::default(),
        None,
        &transitus_core::settings::UserSettings::default(),
    );
    assert_eq!(spec.allowed_by(&effective), Ok(()));
    effective.local_shells_allowed = false;
    assert_eq!(spec.allowed_by(&effective), Err(SpecError::LocalShellsOff));

    let ssh = ConnectSpec::from_session(
        &ssh_session("web", None),
        &crate::session::spec::no_profiles(),
        &store(&[]),
        &ProxyMode::System,
        false,
    )
    .unwrap();
    assert_eq!(ssh.allowed_by(&effective), Ok(()));
}

#[test]
fn serial_and_telnet_sessions_resolve_and_remote_desktops_are_not_supported_yet() {
    let mut serial = ssh_session("console", None);
    serial.protocol = ProtocolConfig::Serial(SerialSessionConfig {
        port: "COM3".into(),
        baud_rate: Some(9600),
        data_bits: Some(DataBits::Eight),
        parity: Some(Parity::None),
        stop_bits: Some(StopBits::One),
        flow_control: Some(FlowControl::None),
        credential: None,
    });
    let spec = ConnectSpec::from_session(
        &serial,
        &crate::session::spec::no_profiles(),
        &store(&[]),
        &ProxyMode::System,
        false,
    )
    .unwrap();
    assert_eq!(spec.protocol(), Protocol::Serial);
    assert!(!spec.needs_username());
    assert_eq!(spec.endpoint(), "COM3");

    let quick = QuickConnect {
        protocol: QuickProtocol::Telnet,
        username: None,
        host: "2001:db8::1".into(),
        port: 23,
        port_typed: true,
    };
    let spec = ConnectSpec::quick(
        &quick,
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .unwrap();
    assert_eq!(spec.endpoint(), "[2001:db8::1]:23");
    assert!(!spec.needs_username());

    let ssh = QuickConnect {
        protocol: QuickProtocol::Ssh,
        username: Some("alice".into()),
        host: "db.example".into(),
        port: 2222,
        port_typed: true,
    };
    let spec = ConnectSpec::quick(
        &ssh,
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .unwrap();
    assert!(!spec.needs_username(), "the typed user logs in, no prompt");
    assert_eq!(spec.username(), Some("alice"));
    assert_eq!(spec.title, "alice@db.example:2222");
    let without = ConnectSpec::quick(
        &QuickConnect {
            username: None,
            ..ssh.clone()
        },
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .unwrap();
    assert!(without.needs_username());
    assert_ne!(
        spec.key.to_string(),
        without.key.to_string(),
        "names remembered by key stay apart per user"
    );

    let rdp = QuickConnect {
        protocol: QuickProtocol::Rdp,
        ..quick
    };
    assert_eq!(
        ConnectSpec::quick(
            &rdp,
            &crate::session::spec::no_profiles(),
            &ProxyMode::System
        ),
        Err(SpecError::Unsupported("RDP"))
    );
}

#[test]
fn sftp_scp_and_ftp_sessions_open_files() {
    let ssh = ssh_session("files", None);
    let config = ssh.protocol.ssh().expect("ssh settings").clone();
    for (protocol, files, title) in [
        (
            ProtocolConfig::Sftp(config.clone()),
            FileProtocol::Sftp,
            "sftp",
        ),
        (
            ProtocolConfig::Scp(config.clone()),
            FileProtocol::Scp,
            "scp",
        ),
    ] {
        let session = Session {
            protocol,
            ..ssh.clone()
        };
        let spec = ConnectSpec::from_session(
            &session,
            &crate::session::spec::no_profiles(),
            &store(&[]),
            &ProxyMode::System,
            false,
        )
        .expect("a file session connects over SSH");
        assert_eq!(spec.files, Some(files));
        assert!(matches!(&spec.target, Target::Ssh(target) if target.host == config.host));
        assert_eq!(spec.title_context().protocol, title);
    }
    let plain = ConnectSpec::from_session(
        &ssh,
        &crate::session::spec::no_profiles(),
        &store(&[]),
        &ProxyMode::System,
        false,
    )
    .expect("ssh");
    assert_eq!(plain.files, None, "an SSH session stays a terminal");

    let ftp = |security| {
        ProtocolConfig::Ftp(transitus_core::model::FtpSessionConfig {
            host: "ftp.example".into(),
            security: Some(security),
            ..Default::default()
        })
    };
    for (security, title) in [
        (FtpSecurity::Plain, "ftp"),
        (FtpSecurity::ImplicitTls, "ftps"),
    ] {
        let session = Session {
            protocol: ftp(security),
            ..ssh.clone()
        };
        let spec = ConnectSpec::from_session(
            &session,
            &crate::session::spec::no_profiles(),
            &store(&[]),
            &ProxyMode::System,
            false,
        )
        .expect("an FTP session opens files");
        assert_eq!(spec.files, Some(FileProtocol::Ftp));
        assert!(
            matches!(&spec.target, Target::Ftp(ftp) if ftp.config.settings().security == security && ftp.chain.is_none())
        );
        assert!(!spec.needs_username(), "FTP falls back to anonymous");
        assert_eq!(spec.title_context().protocol, title);
        assert_eq!(spec.endpoint(), "ftp.example:21");
        assert_eq!(spec.with_username("ops").endpoint(), "ops@ftp.example:21");
    }
    let sftp = QuickConnect {
        protocol: QuickProtocol::Sftp,
        username: Some("ops".into()),
        host: "files.example".into(),
        port: QuickProtocol::Sftp.default_port(),
        port_typed: true,
    };
    let spec = ConnectSpec::quick(
        &sftp,
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .expect("quick sftp");
    assert_eq!(spec.files, Some(FileProtocol::Sftp));
    assert_eq!(spec.username(), Some("ops"));
    let ftp = QuickConnect {
        protocol: QuickProtocol::Ftp,
        port: QuickProtocol::Ftp.default_port(),
        port_typed: true,
        ..sftp.clone()
    };
    let spec = ConnectSpec::quick(
        &ftp,
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .expect("quick ftp");
    assert_eq!(spec.files, Some(FileProtocol::Ftp));
    let Target::Ftp(target) = &spec.target else {
        panic!("an FTP target");
    };
    assert_eq!(
        target.config.security,
        Some(FtpSecurity::ExplicitTls),
        "a quick connect never signs in unencrypted"
    );
    assert_eq!(target.config.username.as_deref(), Some("ops"));
    assert_eq!(
        (target.config.host.as_str(), target.config.dial_port()),
        ("files.example", 21)
    );
    for quick in [sftp, ftp] {
        let key = SessionKey::Quick(quick);
        assert_eq!(key.to_string().parse::<SessionKey>(), Ok(key));
    }
}

#[test]
fn a_stored_empty_user_name_shows_no_user() {
    let open = |session: &Session| {
        ConnectSpec::from_session(
            session,
            &crate::session::spec::no_profiles(),
            &store(&[]),
            &ProxyMode::System,
            false,
        )
        .expect("opens")
    };
    let ssh = ssh_session("a", None);
    let ftp = Session {
        protocol: ProtocolConfig::Ftp(transitus_core::model::FtpSessionConfig {
            host: "ftp.example".into(),
            username: Some(String::new()),
            ..Default::default()
        }),
        ..ssh.clone()
    };
    let spec = open(&ftp);
    assert_eq!(spec.endpoint(), "ftp.example:21");
    assert_eq!(spec.title_context().user, None);
    let spec = spec.with_username("ops");
    assert_eq!(spec.endpoint(), "ops@ftp.example:21");
    assert_eq!(spec.title_context().user.as_deref(), Some("ops"));

    let blank = open(&ssh).with_username("");
    assert!(!blank.endpoint().contains('@'), "{}", blank.endpoint());
    assert_eq!(blank.title_context().user, None);
    let named = open(&ssh).with_username("ops");
    assert_eq!(named.endpoint(), format!("ops@{}", blank.endpoint()));

    let quick = QuickConnect {
        protocol: QuickProtocol::Ftp,
        username: Some(String::new()),
        host: "files.example".into(),
        port: QuickProtocol::Ftp.default_port(),
        port_typed: true,
    };
    let spec = ConnectSpec::quick(
        &quick,
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .expect("quick ftp");
    assert_eq!(spec.endpoint(), "files.example:21");
    assert_eq!(spec.title_context().user, None);
}

#[test]
fn an_sftp_session_is_a_jump_host_for_an_ssh_session() {
    let jump = ssh_session("files", None);
    let jump = Session {
        protocol: ProtocolConfig::Sftp(jump.protocol.ssh().expect("ssh").clone()),
        ..jump
    };
    let target = ssh_session("t", Some(ProxyRef::Session(jump.id)));

    let spec = ConnectSpec::from_session(
        &target,
        &crate::session::spec::no_profiles(),
        &store(&[&jump, &target]),
        &ProxyMode::System,
        false,
    )
    .expect("connects through the SFTP session");

    assert_eq!(spec.route().as_deref(), Some("files -> t"));
}

#[test]
fn the_app_proxy_applies_to_quick_connects() {
    let quick = QuickConnect {
        protocol: QuickProtocol::Ssh,
        username: None,
        host: "h".into(),
        port: 22,
        port_typed: true,
    };
    let proxy = ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Socks,
        host: "proxy".into(),
        port: 1080,
        credential: None,
        username: None,
        socks_version: SocksVersion::V5,
    });

    let spec = ConnectSpec::quick(&quick, &crate::session::spec::no_profiles(), &proxy).unwrap();

    assert!(
        spec.route()
            .is_some_and(|route| route.contains("proxy:1080"))
    );
}

#[test]
fn a_quick_local_shell_has_no_route_even_through_the_app_proxy() {
    let proxy = ProxyMode::Custom(ProxyConfig {
        kind: ProxyKind::Socks,
        host: "proxy".into(),
        port: 1080,
        credential: None,
        username: None,
        socks_version: SocksVersion::V5,
    });
    let spec = ConnectSpec::quick(
        &QuickConnect::local_shell(),
        &crate::session::spec::no_profiles(),
        &proxy,
    )
    .unwrap();

    assert_eq!(spec.target, Target::LocalShell);
    assert_eq!(spec.title, "localhost");
    assert_eq!(spec.route(), None);
    assert_eq!(spec.key.to_string(), "quick:local:localhost");
}

#[test]
fn the_local_shell_key_reads_back_and_refuses_other_targets() {
    let key = SessionKey::Quick(QuickConnect::local_shell());
    assert_eq!(key.to_string(), "quick:local:localhost");
    assert_eq!("quick:local:localhost".parse::<SessionKey>(), Ok(key));
    for bad in [
        "quick:local",
        "quick:local:",
        "quick:local:db",
        "quick:local:localhost:22",
    ] {
        assert!(bad.parse::<SessionKey>().is_err(), "{bad}");
    }
}

#[test]
fn session_keys_round_trip() {
    let id = SessionId::random();
    for key in [
        SessionKey::Saved(id),
        SessionKey::Quick(QuickConnect {
            protocol: QuickProtocol::Ssh,
            username: None,
            host: "fe80::1".into(),
            port: 2222,
            port_typed: true,
        }),
        SessionKey::Quick(QuickConnect {
            protocol: QuickProtocol::Telnet,
            username: None,
            host: "router".into(),
            port: 23,
            port_typed: true,
        }),
        SessionKey::Quick(QuickConnect {
            protocol: QuickProtocol::Ssh,
            username: Some("alice".into()),
            host: "fe80::1".into(),
            port: 22,
            port_typed: true,
        }),
    ] {
        assert_eq!(key.to_string().parse::<SessionKey>(), Ok(key));
    }
    assert_eq!(
        SessionKey::Quick(QuickConnect {
            protocol: QuickProtocol::Ssh,
            username: Some("alice".into()),
            host: "db".into(),
            port: 22,
            port_typed: true,
        })
        .to_string(),
        "quick:ssh:alice@db:22"
    );
    assert_eq!(
        "quick:ssh:db:22".parse::<SessionKey>(),
        Ok(SessionKey::Quick(QuickConnect {
            protocol: QuickProtocol::Ssh,
            username: None,
            host: "db".into(),
            port: 22,
            port_typed: true,
        })),
        "a key saved before users were accepted"
    );
    for bad in [
        "",
        "s1",
        "quick:ssh:host",
        "quick:gopher:h:1",
        "quick:ssh::22",
        "quick:ssh:h:0",
        "quick:ssh:@h:22",
        "quick:ssh:a b@h:22",
    ] {
        assert!(bad.parse::<SessionKey>().is_err(), "{bad}");
    }
}

#[test]
fn tab_keys_keep_the_text_saved_layouts_hold() {
    let id = SessionId(uuid::Uuid::from_u128(
        0x0123_4567_89ab_cdef_0123_4567_89ab_cdef,
    ));
    let saved = "01234567-89ab-cdef-0123-456789abcdef";
    let quick = |protocol, username: Option<&str>| {
        SessionKey::Quick(QuickConnect {
            protocol,
            username: username.map(str::to_owned),
            host: "fe80::1".into(),
            port: 2222,
            port_typed: true,
        })
    };
    let keys = [
        (SessionKey::Saved(id).to_string(), saved.to_owned()),
        (
            quick(QuickProtocol::Ssh, Some("alice")).to_string(),
            "quick:ssh:alice@fe80::1:2222".into(),
        ),
        (
            quick(QuickProtocol::Telnet, None).to_string(),
            "quick:telnet:fe80::1:2222".into(),
        ),
        (
            quick(QuickProtocol::Rdp, None).to_string(),
            "quick:rdp:fe80::1:2222".into(),
        ),
        (
            quick(QuickProtocol::Vnc, None).to_string(),
            "quick:vnc:fe80::1:2222".into(),
        ),
        (
            quick(QuickProtocol::Sftp, None).to_string(),
            "quick:sftp:fe80::1:2222".into(),
        ),
        (
            quick(QuickProtocol::Ftp, None).to_string(),
            "quick:ftp:fe80::1:2222".into(),
        ),
        (
            SessionKey::Quick(QuickConnect::local_shell()).to_string(),
            "quick:local:localhost".into(),
        ),
        (RdpKey::Saved(id).to_string(), format!("rdp:saved:{saved}")),
        (
            RdpKey::Quick {
                host: "win".into(),
                port: 3389,
                username: Some(r"CORP\alice".into()),
            }
            .to_string(),
            r"rdp:quick:CORP\alice@win:3389".into(),
        ),
        (VncKey::Saved(id).to_string(), format!("vnc:saved:{saved}")),
        (
            VncKey::Quick {
                host: "2001:db8::1".into(),
                port: 5900,
                username: None,
            }
            .to_string(),
            "vnc:quick:2001:db8::1:5900".into(),
        ),
    ];
    for (written, held) in keys {
        assert_eq!(written, held);
        let read_back = [
            held.parse::<SessionKey>().map(|key| key.to_string()),
            held.parse::<RdpKey>().map(|key| key.to_string()),
            held.parse::<VncKey>().map(|key| key.to_string()),
        ];
        assert_eq!(
            read_back.iter().filter(|read| read.is_ok()).count(),
            1,
            "exactly one integration reads {held}"
        );
        assert!(read_back.contains(&Ok(held.clone())), "{held}");
    }
}

/// The "System" proxy mode, with the operating system's settings injected.
mod system_proxy {
    use transitus_core::model::{ProfileProtocol, RdpSessionConfig, VncSessionConfig};

    use super::*;
    use crate::rdp_session::RdpTarget;
    use crate::remote_profiles::QuickProfile;
    use crate::vnc::connect::VncTarget;

    use super::super::test_proxy::Injected;

    fn os(vars: &[(&str, &str)]) -> Injected {
        let vars: HashMap<String, String> = vars
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        Injected::new(SystemProxy::from_env(|name| vars.get(name).cloned()))
    }

    fn quick(protocol: QuickProtocol, host: &str, port: u16) -> QuickConnect {
        QuickConnect {
            protocol,
            username: None,
            host: host.into(),
            port,
            port_typed: true,
        }
    }

    fn with_protocol(name: &str, protocol: ProtocolConfig) -> Session {
        Session {
            protocol,
            ..ssh_session(name, None)
        }
    }

    fn rdp_session(host: &str) -> Session {
        with_protocol(
            "desk",
            ProtocolConfig::Rdp(RdpSessionConfig {
                host: host.into(),
                port: Some(3389),
                display: Default::default(),
                credential: None,
                proxy: None,
                security: Some(Default::default()),
                connect_timeout_secs: None,
                connect_attempts: Some(3),
                channels: Default::default(),
                action_bar: None,
                action_bar_position: None,
                gateway: None,
            }),
        )
    }

    fn vnc_session(host: &str) -> Session {
        with_protocol(
            "kvm",
            ProtocolConfig::Vnc(VncSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host: host.into(),
                port: Some(5901),
                display: Default::default(),
                credential: None,
                proxy: None,
                action_bar: None,
                allow_cleartext_credential: None,
            }),
        )
    }

    fn quick_route(protocol: QuickProtocol, host: &str, port: u16) -> Option<String> {
        ConnectSpec::quick(
            &quick(protocol, host, port),
            &crate::session::spec::no_profiles(),
            &ProxyMode::System,
        )
        .unwrap()
        .route()
    }

    /// The status bar line of a quick SSH connect to `db.example:22` under `mode`.
    fn status_line(mode: &ProxyMode) -> String {
        use crate::session::connect::ConnectionState;
        use crate::session::status_bar::SessionStatus;

        let spec = ConnectSpec::quick(
            &quick(QuickProtocol::Ssh, "db.example", 22),
            &crate::session::spec::no_profiles(),
            mode,
        )
        .unwrap();
        let mut status = SessionStatus::new(Protocol::Ssh, spec.endpoint());
        status.set_route(spec.route());
        status.summary(&ConnectionState::Connected)
    }

    #[test]
    fn the_status_bar_names_a_system_proxy_a_custom_proxy_and_nothing_for_a_direct_connect() {
        let custom = ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Socks,
            host: "gate.corp".into(),
            port: 1080,
            credential: None,
            username: None,
            socks_version: SocksVersion::V5,
        });
        {
            let _os = os(&[("ALL_PROXY", "http://proxy.corp:3128")]);

            let system = status_line(&ProxyMode::System);
            assert!(
                system.contains("via system proxy proxy.corp:3128"),
                "{system}"
            );
            let own = status_line(&custom);
            assert!(own.contains("via proxy gate.corp:1080"), "{own}");
            assert!(!own.contains("system"), "{own}");
        }
        let _os = os(&[]);

        let direct = status_line(&ProxyMode::System);
        assert!(
            !direct.contains("via") && !direct.contains("proxy"),
            "{direct}"
        );
    }

    #[test]
    fn a_terminal_quick_connect_goes_through_the_http_proxy_of_the_system() {
        let _os = os(&[("HTTPS_PROXY", "http://proxy.corp:3128")]);

        let route = quick_route(QuickProtocol::Ssh, "db.example", 22).expect("proxied");

        assert_eq!(
            route,
            "system proxy proxy.corp:3128 (HTTP CONNECT) -> db.example:22"
        );
    }

    #[test]
    fn a_socks_proxy_of_the_system_is_used_as_socks() {
        let _os = os(&[("ALL_PROXY", "socks5h://gate.corp:1080")]);

        let route = quick_route(QuickProtocol::Telnet, "switch.example", 23).unwrap();

        assert!(
            route.starts_with("system proxy gate.corp:1080 (SOCKS5)"),
            "{route}"
        );
    }

    #[test]
    fn a_bypassed_host_and_loopback_connect_directly() {
        let _os = os(&[
            ("HTTPS_PROXY", "proxy.corp:3128"),
            ("NO_PROXY", ".internal.example,10.0.0.0/8"),
        ]);

        assert_eq!(
            quick_route(QuickProtocol::Ssh, "db.internal.example", 22),
            None
        );
        assert_eq!(quick_route(QuickProtocol::Ssh, "10.9.9.9", 22), None);
        assert_eq!(quick_route(QuickProtocol::Ssh, "localhost", 22), None);
        assert_eq!(quick_route(QuickProtocol::Ssh, "127.0.0.1", 22), None);
        assert_eq!(quick_route(QuickProtocol::Ssh, "::1", 22), None);
        assert!(quick_route(QuickProtocol::Ssh, "db.public.example", 22).is_some());
    }

    #[test]
    fn no_system_proxy_is_a_direct_connection() {
        let _os = os(&[]);

        assert_eq!(quick_route(QuickProtocol::Ssh, "db.example", 22), None);
        let session = ssh_session("core", None);
        let spec = ConnectSpec::from_session(
            &session,
            &crate::session::spec::no_profiles(),
            &store(&[&session]),
            &ProxyMode::System,
            false,
        )
        .unwrap();
        assert_eq!(spec.route(), None);
    }

    #[test]
    fn a_saved_terminal_session_follows_the_system_proxy() {
        let _os = os(&[("http_proxy", "proxy.corp:8080")]);
        let session = ssh_session("core", None);

        let spec = ConnectSpec::from_session(
            &session,
            &crate::session::spec::no_profiles(),
            &store(&[&session]),
            &ProxyMode::System,
            false,
        )
        .unwrap();

        assert_eq!(
            spec.route().as_deref(),
            Some("system proxy proxy.corp:8080 (HTTP CONNECT) -> core")
        );
    }

    #[test]
    fn the_system_proxy_is_dialled_first_and_checked_against_the_first_hop() {
        let jump = ssh_session("bastion", None);
        let target = ssh_session("inner", Some(ProxyRef::Session(jump.id)));
        let sessions = store(&[&jump, &target]);
        let route = |no_proxy: &str| {
            let _os = os(&[("ALL_PROXY", "proxy.corp:3128"), ("NO_PROXY", no_proxy)]);
            ConnectSpec::from_session(
                &target,
                &crate::session::spec::no_profiles(),
                &sessions,
                &ProxyMode::System,
                false,
            )
            .unwrap()
            .route()
            .unwrap()
        };

        assert!(route("").starts_with("system proxy proxy.corp:3128 (HTTP CONNECT) -> bastion"));
        // The jump host is on the bypass list; the final target alone being so is not enough.
        assert_eq!(route("bastion.lan"), "bastion -> inner");
        assert!(route("inner.lan").starts_with("system proxy proxy.corp:3128"));
    }

    #[test]
    fn a_session_that_starts_with_its_own_proxy_gets_no_second_one() {
        let _os = os(&[("ALL_PROXY", "proxy.corp:3128")]);
        let mut session = ssh_session("core", None);
        if let ProtocolConfig::Ssh(ssh) = &mut session.protocol {
            ssh.proxy = Some(
                ProxyRef::Http {
                    host: "own.corp".into(),
                    port: 8080,
                    credential: None,
                    username: None,
                }
                .into(),
            );
        }

        let route = ConnectSpec::from_session(
            &session,
            &crate::session::spec::no_profiles(),
            &store(&[&session]),
            &ProxyMode::System,
            false,
        )
        .unwrap()
        .route()
        .unwrap();

        assert!(
            route.starts_with("own.corp:8080") && !route.contains("proxy.corp"),
            "{route}"
        );
    }

    #[test]
    fn a_custom_proxy_ignores_the_system_and_proxies_even_loopback() {
        let _os = os(&[("ALL_PROXY", "system.corp:3128"), ("NO_PROXY", "*")]);
        let custom = ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Socks,
            host: "custom.corp".into(),
            port: 1080,
            credential: None,
            username: None,
            socks_version: SocksVersion::V5,
        });

        for host in ["db.example", "localhost"] {
            let spec = ConnectSpec::quick(
                &quick(QuickProtocol::Ssh, host, 22),
                &crate::session::spec::no_profiles(),
                &custom,
            )
            .unwrap();
            let route = spec.route().unwrap();
            assert!(
                route.starts_with("proxy custom.corp:1080") && !route.contains("system.corp"),
                "{route}"
            );
        }
    }

    #[test]
    fn a_policy_locked_to_system_applies_discovery_and_drops_the_session_jump_host() {
        let _os = os(&[("ALL_PROXY", "proxy.corp:3128")]);
        let jump = ssh_session("bastion", None);
        let target = ssh_session("inner", Some(ProxyRef::Session(jump.id)));

        let locked = ConnectSpec::from_session(
            &target,
            &crate::session::spec::no_profiles(),
            &store(&[&jump, &target]),
            &ProxyMode::System,
            true,
        )
        .unwrap();

        assert_eq!(
            locked.route().as_deref(),
            Some("system proxy proxy.corp:3128 (HTTP CONNECT) -> inner")
        );
    }

    #[test]
    fn rdp_targets_follow_the_system_proxy() {
        let _os = os(&[
            ("HTTPS_PROXY", "proxy.corp:3128"),
            ("NO_PROXY", "lan.example"),
        ]);
        let chain = |target: Option<Result<RdpTarget, String>>| {
            target.expect("an RDP target").expect("connectable").chain
        };
        let session = rdp_session("win.example");
        let only = store(&[&session]);

        let saved = chain(RdpTarget::from_session(
            &session,
            &only,
            &ProxyMode::System,
            false,
        ));
        let quick_rdp = chain(RdpTarget::quick(
            &quick(QuickProtocol::Rdp, "win.example", 3389),
            &QuickProfile::builtin(ProfileProtocol::Rdp),
            &ProxyMode::System,
        ));
        let bypassed = chain(RdpTarget::quick(
            &quick(QuickProtocol::Rdp, "pc.lan.example", 3389),
            &QuickProfile::builtin(ProfileProtocol::Rdp),
            &ProxyMode::System,
        ));
        let loopback = chain(RdpTarget::quick(
            &quick(QuickProtocol::Rdp, "127.0.0.1", 3389),
            &QuickProfile::builtin(ProfileProtocol::Rdp),
            &ProxyMode::System,
        ));

        assert_eq!(
            saved.expect("through the proxy").describe(),
            "system proxy proxy.corp:3128 (HTTP CONNECT) -> desk"
        );
        assert_eq!(
            quick_rdp.expect("through the proxy").describe(),
            "system proxy proxy.corp:3128 (HTTP CONNECT) -> win.example:3389"
        );
        assert!(bypassed.is_none());
        assert!(loopback.is_none());
    }

    #[test]
    fn vnc_targets_follow_the_system_proxy() {
        let _os = os(&[("SOCKS_PROXY", "socks.corp"), ("NO_PROXY", "lan.example")]);
        let chain = |target: Option<Result<VncTarget, String>>| {
            target.expect("a VNC target").expect("connectable").chain
        };
        let session = vnc_session("kvm.example");
        let only = store(&[&session]);

        let saved = chain(VncTarget::from_session(
            &session,
            &only,
            &ProxyMode::System,
            false,
        ));
        let quick_vnc = chain(VncTarget::quick(
            &quick(QuickProtocol::Vnc, "kvm.example", 5900),
            &QuickProfile::builtin(ProfileProtocol::Vnc),
            &ProxyMode::System,
        ));
        let bypassed = chain(VncTarget::quick(
            &quick(QuickProtocol::Vnc, "kvm.lan.example", 5900),
            &QuickProfile::builtin(ProfileProtocol::Vnc),
            &ProxyMode::System,
        ));
        let loopback = chain(VncTarget::quick(
            &quick(QuickProtocol::Vnc, "localhost", 5900),
            &QuickProfile::builtin(ProfileProtocol::Vnc),
            &ProxyMode::System,
        ));

        assert_eq!(
            saved.expect("through the proxy").describe(),
            "system proxy socks.corp:1080 (SOCKS5) -> kvm"
        );
        assert_eq!(
            quick_vnc.expect("through the proxy").describe(),
            "system proxy socks.corp:1080 (SOCKS5) -> kvm.example:5900"
        );
        assert!(bypassed.is_none());
        assert!(loopback.is_none());
    }

    #[test]
    fn nothing_configured_leaves_remote_desktops_direct() {
        let _os = os(&[]);

        let rdp = RdpTarget::quick(
            &quick(QuickProtocol::Rdp, "win.example", 3389),
            &QuickProfile::builtin(ProfileProtocol::Rdp),
            &ProxyMode::System,
        )
        .unwrap()
        .unwrap();
        let vnc = VncTarget::quick(
            &quick(QuickProtocol::Vnc, "kvm.example", 5900),
            &QuickProfile::builtin(ProfileProtocol::Vnc),
            &ProxyMode::System,
        )
        .unwrap()
        .unwrap();

        assert!(rdp.chain.is_none() && vnc.chain.is_none());
    }

    #[test]
    fn the_injected_proxy_is_dropped_with_its_guard() {
        drop(os(&[("ALL_PROXY", "proxy.corp:3128")]));

        assert_eq!(quick_route(QuickProtocol::Ssh, "db.example", 22), None);
    }
}

mod saved_from_quick {
    use super::*;

    fn address(protocol: &ProtocolConfig) -> (&str, Option<u16>) {
        match protocol {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) => (&c.host, c.port),
            ProtocolConfig::Telnet(c) => (&c.host, c.port),
            ProtocolConfig::Ftp(c) => (&c.host, c.port),
            ProtocolConfig::Rdp(c) => (&c.host, c.port),
            ProtocolConfig::Vnc(c) => (&c.host, c.port),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn quick(protocol: QuickProtocol, port: u16) -> QuickConnect {
        QuickConnect {
            protocol,
            username: Some("ops".into()),
            host: "box.example".into(),
            port,
            port_typed: true,
        }
    }

    #[test]
    fn terminal_and_file_protocols_carry_address_user_and_no_credential() {
        for protocol in [
            QuickProtocol::Ssh,
            QuickProtocol::Sftp,
            QuickProtocol::Telnet,
            QuickProtocol::Ftp,
        ] {
            let request = quick(protocol, 2222);
            let session = request.to_saved_session().expect("saved session");

            assert_eq!(session.name, "ops@box.example:2222");
            assert_eq!(session.folder, None);
            assert_eq!(
                address(&session.protocol),
                ("box.example", Some(2222)),
                "{protocol:?}"
            );
            assert_eq!(
                *session.protocol.credential_unit(),
                Some(CredentialChoice::None)
            );
            assert_eq!(session.protocol_profile, None);
            assert_eq!(session.terminal, TerminalSettings::default());
            match &session.protocol {
                ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) => {
                    assert_eq!(c.username.as_deref(), Some("ops"));
                    assert!(c.auth_method.is_none() && c.options == SshSessionOptions::default());
                }
                ProtocolConfig::Ftp(c) => {
                    assert_eq!(c.username.as_deref(), Some("ops"));
                    assert!(c.security.is_none() && c.passive.is_none());
                }
                ProtocolConfig::Telnet(c) => assert!(c.terminal_type.is_none()),
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[test]
    fn remote_desktop_keys_carry_address_and_inherit_every_unit() {
        let rdp = RdpKey::Quick {
            host: "win.example".into(),
            port: 3390,
            username: Some("admin".into()),
        }
        .to_saved_session()
        .expect("rdp");
        let ProtocolConfig::Rdp(config) = &rdp.protocol else {
            panic!("not RDP");
        };
        assert_eq!(rdp.name, "admin@win.example:3390");
        assert_eq!(config.host, "win.example");
        assert_eq!(config.port, Some(3390));
        assert_eq!(config.credential, Some(CredentialChoice::None));
        assert!(config.security.is_none() && config.gateway.is_none());
        assert_eq!(config.display, RdpDisplayOverrides::default());

        let vnc = VncKey::Quick {
            host: "kiosk.example".into(),
            port: 5901,
            username: None,
        }
        .to_saved_session()
        .expect("vnc");
        let ProtocolConfig::Vnc(config) = &vnc.protocol else {
            panic!("not VNC");
        };
        assert_eq!(vnc.name, "kiosk.example:5901");
        assert_eq!(config.port, Some(5901));
        assert_eq!(config.credential, Some(CredentialChoice::None));
        assert_eq!(config.display, VncDisplayOverrides::default());
    }

    #[test]
    fn the_standard_port_is_left_to_the_profile() {
        for protocol in QuickProtocol::ALL {
            let session = quick(protocol, protocol.default_port())
                .to_saved_session()
                .expect("saved session");

            assert_eq!(address(&session.protocol).1, None, "{protocol:?}");
        }
    }

    #[test]
    fn a_saved_key_and_a_local_shell_have_nothing_to_save() {
        assert!(
            RdpKey::Saved(SessionId::random())
                .to_saved_session()
                .is_none()
        );
        assert!(
            VncKey::Saved(SessionId::random())
                .to_saved_session()
                .is_none()
        );
        assert!(QuickConnect::local_shell().to_saved_session().is_none());
    }

    #[test]
    fn each_conversion_is_a_new_session() {
        let request = quick(QuickProtocol::Ssh, 22);

        assert_ne!(
            request.to_saved_session().unwrap().id,
            request.to_saved_session().unwrap().id
        );
    }
}
