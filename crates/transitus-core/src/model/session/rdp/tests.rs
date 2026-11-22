use super::*;
use crate::model::session::{ClipboardSharing, RdpChannelSettings, RdpDriveShare};
use crate::model::{
    FolderId, GatewayCredential, ProtocolConfig, RdpGateway, Session, credential_ref::CredentialRef,
};

#[test]
fn an_rdp_session_saved_before_7_2_loads_with_nla_and_default_reconnects() {
    let text = r#"
            id = "6f1f0c4e-2b6a-4a57-9a0e-8d8f0f6f1a11"
            name = "win"
            folder = "0b8c1c52-5a0e-4a8e-9e55-4d0ad4c0e0a1"
            tags = []
            schema_version = 1
            [protocol]
            protocol = "Rdp"
            host = "win.example"
            port = 3389
            [protocol.display]
        "#;
    let session: Session = toml::from_str(text).expect("an older RDP session loads");
    assert_eq!(
        session.folder,
        Some(FolderId(
            uuid::Uuid::parse_str("0b8c1c52-5a0e-4a8e-9e55-4d0ad4c0e0a1").expect("id")
        ))
    );
    let ProtocolConfig::Rdp(config) = session.protocol else {
        panic!("rdp session");
    };
    let settings = config.settings();
    assert_eq!(settings.security, RdpSecurity::Nla);
    assert_eq!(config.connect_settings(), ConnectAttemptsSettings::RDP);
    assert_eq!(settings.scale.percent(), None);
    let channels = settings.channels();
    assert_eq!(channels, RdpChannelSettings::default());
    assert_eq!(channels.clipboard, ClipboardSharing::Both);
    assert_eq!(channels.drive, None);
    assert_eq!(channels.smartcard, None);
    assert_eq!(settings.monitors, RdpMonitorChoice::default());
    assert!(!settings.monitors.on_monitors && !settings.monitors.span);
    assert_eq!(
        config.overrides(),
        RdpOverrides::default(),
        "every unit inherits"
    );

    let resaved = toml::to_string(&config).expect("serialize");
    assert!(!resaved.contains("monitors"), "{resaved}");
}

#[test]
fn a_populated_rdp_monitor_choice_round_trips_through_toml_and_json() {
    let config = RdpSessionConfig {
        host: "win.example".into(),
        port: Some(3389),
        display: RdpDisplayOverrides {
            scale_percent: Some(RdpScale::Percent(150)),
            monitors: Some(RdpMonitorChoice {
                on_monitors: true,
                left_out: ["DELL U2720Q".to_string(), "\\\\.\\DISPLAY2".to_string()].into(),
                span: true,
            }),
        },
        credential: None,
        proxy: None,
        security: Some(RdpSecurity::default()),
        connect_timeout_secs: None,
        connect_attempts: Some(ConnectAttemptsSettings::RDP.attempts),
        channels: RdpChannelSettings {
            drive: Some(RdpDriveShare {
                read_only: true,
                ..RdpDriveShare::new("/home/me/share")
            }),
            ..RdpChannelSettings::default()
        }
        .into(),
        action_bar: None,
        action_bar_position: Some(RdpBarPosition::Bottom),
        gateway: Some(RdpGatewayChoice::Via(RdpGateway {
            host: "gw.example.com".into(),
            port: None,
            credential: GatewayCredential::Use(CredentialRef::random()),
            usage: Default::default(),
            transport: Default::default(),
        })),
    };
    let text = toml::to_string(&config).expect("serialize");
    assert_eq!(toml::from_str::<RdpSessionConfig>(&text).unwrap(), config);
    let json = serde_json::to_string(&config).expect("serialize");
    assert_eq!(
        serde_json::from_str::<RdpSessionConfig>(&json).unwrap(),
        config
    );
}

#[test]
fn the_rdp_action_bar_position_defaults_to_left_and_a_file_without_it_inherits() {
    assert_eq!(RdpBarPosition::default(), RdpBarPosition::Left);
    assert_eq!(
        RdpSettings::builtin().action_bar_position,
        RdpBarPosition::Left
    );
    let older = "host = \"win.example\"\nport = 3389\n";
    let config: RdpSessionConfig = toml::from_str(older).expect("an older file loads");
    assert_eq!(config.action_bar_position, None);
    assert_eq!(config.settings().action_bar_position, RdpBarPosition::Left);
    let text = toml::to_string(&config).expect("serialize");
    assert!(!text.contains("action_bar_position"), "{text}");
}

#[test]
fn the_rdp_action_bar_position_round_trips_for_every_edge() {
    for position in RdpBarPosition::ALL {
        let older = "host = \"win.example\"\n";
        let mut config: RdpSessionConfig = toml::from_str(older).expect("load");
        config.action_bar_position = Some(position);
        let text = toml::to_string(&config).expect("serialize");
        assert!(
            text.contains(&format!("action_bar_position = \"{position:?}\"")),
            "{text}"
        );
        assert_eq!(toml::from_str::<RdpSessionConfig>(&text).unwrap(), config);
        let json = serde_json::to_string(&config).expect("serialize");
        assert_eq!(
            serde_json::from_str::<RdpSessionConfig>(&json).unwrap(),
            config
        );
        assert_eq!(config.settings().action_bar_position, position);
    }
    assert!(RdpBarPosition::Left.is_vertical() && RdpBarPosition::Right.is_vertical());
    assert!(!RdpBarPosition::Top.is_vertical() && !RdpBarPosition::Bottom.is_vertical());
}

#[test]
fn an_rdp_session_without_a_gateway_inherits_none_and_a_file_without_the_key_loads() {
    let older = "host = \"win.example\"
port = 3389
";
    let config: RdpSessionConfig = toml::from_str(older).expect("an older file loads");
    assert_eq!(config.gateway, None);
    assert_eq!(config.settings().gateway, RdpGatewayChoice::None);
    let text = toml::to_string(&config).expect("serialize");
    assert!(!text.contains("gateway"), "{text}");
}

#[test]
fn an_rdp_gateway_is_stored_as_a_table_and_none_overrides_an_inherited_one() {
    let credential = CredentialRef::random();
    let gateway = RdpGateway {
        host: "gw.example.com".into(),
        port: Some(8443),
        credential: GatewayCredential::Use(credential),
        usage: Default::default(),
        transport: Default::default(),
    };
    let mut config: RdpSessionConfig = toml::from_str(
        "host = \"win.example\"
",
    )
    .expect("load");
    config.gateway = Some(RdpGatewayChoice::Via(gateway.clone()));
    let text = toml::to_string(&config).expect("serialize");
    assert!(text.contains("[gateway]"), "{text}");
    assert!(text.contains("host = \"gw.example.com\""), "{text}");
    assert!(text.contains("port = 8443"), "{text}");
    assert_eq!(toml::from_str::<RdpSessionConfig>(&text).unwrap(), config);
    assert_eq!(
        config.settings().gateway,
        RdpGatewayChoice::Via(gateway),
        "the session's own gateway is what the unit resolves to"
    );

    config.gateway = Some(RdpGatewayChoice::None);
    let text = toml::to_string(&config).expect("serialize");
    assert!(text.contains("gateway = \"none\""), "{text}");
    assert_eq!(toml::from_str::<RdpSessionConfig>(&text).unwrap(), config);
}

#[test]
fn rdp_monitor_choice_validate_enforces_its_limits() {
    let choice = |names: Vec<String>| RdpMonitorChoice {
        left_out: names.into_iter().collect(),
        ..RdpMonitorChoice::default()
    };
    assert_eq!(RdpMonitorChoice::default().validate(), Ok(()));
    assert!(RdpMonitorChoice::default().is_default());
    let many = |count: usize| choice((0..count).map(|n| format!("M{n}")).collect());
    assert_eq!(many(MAX_LEFT_OUT_MONITORS).validate(), Ok(()));
    assert_eq!(
        many(MAX_LEFT_OUT_MONITORS + 1).validate(),
        Err(RdpMonitorChoiceError::TooManyMonitors)
    );
    assert_eq!(
        choice(vec!["m".repeat(MAX_MONITOR_NAME_LEN)]).validate(),
        Ok(())
    );
    assert_eq!(
        choice(vec!["m".repeat(MAX_MONITOR_NAME_LEN + 1)]).validate(),
        Err(RdpMonitorChoiceError::NameTooLong)
    );
    assert_eq!(
        choice(vec!["mon\nitor".into()]).validate(),
        Err(RdpMonitorChoiceError::NameControl)
    );
}
