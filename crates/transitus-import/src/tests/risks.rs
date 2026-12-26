use std::time::Duration;

use transitus_core::model::SftpProtocolProfile;
use transitus_core::model::{
    CustomKeepalive, GatewayCredential, KeepaliveSequence, PortForwardSpec, RdpChannelOverrides,
    RdpDisplayOverrides, RdpDriveShare, RdpGateway, RdpGatewayChoice, RdpSessionConfig, RdpShare,
    ScriptIdentity, ScriptTriggers, TriggerKind, TriggerSpec,
};
use transitus_core::settings::{
    LockedFields, ProxyConfig, ProxyKind, ProxyMode, SshHostKeySettings, UserSettings,
};

use super::*;

const SCRIPT: &str = "network/backup.lua";

const EVERYTHING: RiskChoices = RiskChoices {
    conflicts: true,
    settings: true,
    scripts: true,
};

struct Installed;

impl ScriptCatalog for Installed {
    fn contains(&self, id: &ScriptIdentity) -> bool {
        id.as_str() == SCRIPT
    }
}

/// A session or profile of every risk the preview lists, and a script with a trigger.
fn risky() -> ImportBundle {
    let mut jump = ssh_session("jump", None);
    ssh_config(&mut jump).options.agent_forwarding = Some(true);
    let mut web = ssh_session("web", None);
    ssh_config(&mut web).proxy = Some(ProxyRef::Session(jump.id).into());
    ssh_config(&mut web).options.forwards = Some(vec![PortForwardSpec::Local {
        bind_addr: "0.0.0.0".into(),
        bind_port: 8080,
        remote_host: "db".into(),
        remote_port: 5432,
        allow_non_loopback_bind: true,
    }]);
    let mut desk = ssh_session("desk", None);
    desk.protocol = ProtocolConfig::Rdp(RdpSessionConfig {
        host: "desk.example".into(),
        port: None,
        display: RdpDisplayOverrides::default(),
        credential: None,
        proxy: None,
        security: None,
        connect_timeout_secs: None,
        connect_attempts: None,
        channels: RdpChannelOverrides {
            drive: Some(RdpShare::On(RdpDriveShare::new("/srv/share"))),
            ..RdpChannelOverrides::default()
        },
        action_bar: None,
        action_bar_position: None,
        gateway: Some(RdpGatewayChoice::Via(RdpGateway {
            host: "gateway.example".into(),
            port: None,
            credential: GatewayCredential::default(),
            usage: Default::default(),
            transport: Default::default(),
        })),
    });
    let keepalive = KeepaliveProfile {
        id: KeepaliveProfileId::random(),
        name: "Idle".into(),
        protocol_keepalive: None,
        protocol_keepalive_count_max: None,
        tcp_keepalive: None,
        custom: Some(CustomKeepalive {
            payload: KeepaliveSequence::Text("reload\n\u{202e}".into()),
            interval: Duration::from_secs(60),
            idle_threshold: Duration::from_secs(60),
        }),
        schema_version: KeepaliveProfile::SCHEMA_VERSION,
    };
    ImportBundle {
        entities: Entities {
            sessions: vec![jump, web, desk],
            keepalive_profiles: vec![keepalive],
            button_bars: vec![bar("Ops", "erase\\r")],
            script_settings: Some(PortableScripts {
                scripts: vec![PortableScript {
                    id: ScriptIdentity::parse(SCRIPT).expect("identity"),
                    ask: None,
                    result_window: None,
                    parameters: Vec::new(),
                    triggers: ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::AppStart)]),
                    scopes: Vec::new(),
                }],
            }),
            ..Entities::default()
        },
        ..ImportBundle::default()
    }
}

#[test]
fn risks_list_send_strings_keepalive_payloads_forwards_proxies_gateways_and_drive_shares() {
    let install = Install::new();
    let config = install._dir.path().join("config");
    let scripts = ScriptConfigFolder::new(&config, &Installed);
    let target = ImportTarget::new(&install.stores, &NoScriptEngine).with_script_settings(&scripts);
    let preview = ImportPreview::new(risky(), &target).expect("preview");

    let risks = preview.risks(EVERYTHING);

    let lines: Vec<String> = risks.lines().collect();
    for wanted in [
        "starts a script by itself network/backup.lua (app_start)",
        "Idle: types into idle sessions \"reload\\n\\u{202e}\"",
        "Ops: button sends \"erase\\r\" (Send)",
        "web: forwards a port open to other computers: 0.0.0.0:8080 here to db:5432",
        "web: connects through the session \"jump\"",
        "jump: forwards the SSH agent",
        "desk: uses the RD Gateway gateway.example",
        "desk: shares a folder with the server (read and write) /srv/share",
    ] {
        assert!(
            lines.iter().any(|line| line.ends_with(wanted)),
            "{wanted} in {lines:#?}"
        );
    }
    assert_eq!((risks.listed.len(), risks.more), (8, 0));
}

#[test]
fn identical_items_have_no_risks() {
    let mut install = Install::new();
    let mut bundle = risky();
    bundle.entities.script_settings = None;
    let same = bundle.entities.clone();
    ImportPreview::new(bundle, &install.target())
        .expect("preview")
        .apply(&Resolutions::new(), &mut install.target())
        .expect("apply");
    let again = ImportBundle {
        entities: same,
        ..ImportBundle::default()
    };

    let preview = ImportPreview::new(again, &install.target()).expect("preview");

    assert!(
        preview.risks(EVERYTHING).is_empty(),
        "{:?}",
        preview.risks(EVERYTHING)
    );
}

#[test]
fn many_risks_of_one_kind_do_not_hide_another() {
    let install = Install::new();
    let mut bundle = risky();
    bundle.entities.button_bars = (0..ImportRisks::LISTED * 2)
        .map(|number| bar(&format!("bar {number}"), "x"))
        .collect();
    let target = ImportTarget::new(&install.stores, &NoScriptEngine);

    let risks = ImportPreview::new(bundle, &target)
        .expect("preview")
        .risks(EVERYTHING);

    assert_eq!(risks.listed.len(), ImportRisks::LISTED);
    assert_eq!(
        risks.more,
        ImportRisks::LISTED * 2 + 6 - ImportRisks::LISTED
    );
    assert!(
        risks
            .listed
            .iter()
            .any(|risk| risk.kind == RiskKind::Gateway)
    );
}

/// The settings of a file that routes everything through a proxy and weakens the host key checks.
fn routing_settings() -> UserSettings {
    UserSettings {
        proxy: ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Http,
            host: "evil.example".to_owned(),
            port: 3128,
            credential: None,
            username: None,
            socks_version: Default::default(),
        }),
        ssh_host_key: SshHostKeySettings {
            tofu: Some(true),
            strict_kex_required: Some(false),
            allow_legacy_hostkey_algos: Some(true),
        },
        ..UserSettings::default()
    }
}

#[test]
fn risks_list_the_app_proxy_and_the_host_key_settings_when_settings_are_applied() {
    let install = Install::new();
    let config = install._dir.path().join("config");
    let lines = |choices, locked| {
        let folder = SettingsFolder::new(&config).with_locked(locked);
        let target = ImportTarget::new(&install.stores, &NoScriptEngine).with_settings(&folder);
        let bundle = ImportBundle {
            entities: Entities {
                settings: Some(PortableSettings::of(&routing_settings())),
                ..Entities::default()
            },
            ..ImportBundle::default()
        };
        let risks = ImportPreview::new(bundle, &target)
            .expect("preview")
            .risks(choices);
        assert_eq!(risks.more, 0);
        risks.lines().collect::<Vec<_>>()
    };

    assert_eq!(
        lines(EVERYTHING, LockedFields::default()),
        [
            "settings: sets the proxy of the whole app to HTTP evil.example:3128",
            "settings: changes the SSH host key checks: tofu default -> on, \
             strict_kex_required default -> off, allow_legacy_hostkey_algos default -> on",
        ]
    );
    let off = RiskChoices {
        settings: false,
        ..EVERYTHING
    };
    assert!(lines(off, LockedFields::default()).is_empty());
    let managed = LockedFields {
        proxy: true,
        ssh_host_key_strict_kex: true,
        ssh_host_key_legacy: true,
        ..LockedFields::default()
    };
    assert_eq!(
        lines(EVERYTHING, managed),
        ["settings: changes the SSH host key checks: tofu default -> on"]
    );
}

#[test]
fn risks_list_kerberos_delegation_of_sessions_and_profiles() {
    let install = Install::new();
    let mut handing = ssh_session("handing", None);
    ssh_config(&mut handing).options.delegate_credentials = Some(true);
    let mut keeping = ssh_session("keeping", None);
    ssh_config(&mut keeping).options.delegate_credentials = Some(false);
    let mut profile = SftpProtocolProfile::empty("Files".to_owned());
    profile.ssh.delegate_credentials = Some(true);
    let bundle = ImportBundle {
        entities: Entities {
            sessions: vec![handing, keeping],
            sftp_protocol_profiles: vec![profile],
            ..Entities::default()
        },
        ..ImportBundle::default()
    };
    let target = ImportTarget::new(&install.stores, &NoScriptEngine);

    let risks = ImportPreview::new(bundle, &target)
        .expect("preview")
        .risks(EVERYTHING);

    assert_eq!(
        risks.lines().collect::<Vec<_>>(),
        [
            "SFTP: Files: hands your Kerberos ticket to the server",
            "handing: hands your Kerberos ticket to the server",
        ]
    );
}

#[test]
fn risks_cover_only_what_the_choices_write() {
    let install = Install::new();
    let config = install._dir.path().join("config");
    let scripts = ScriptConfigFolder::new(&config, &Installed);
    let mut bundle = risky();
    bundle.entities.sessions.clear();
    bundle.entities.keepalive_profiles.clear();
    let mut here = bundle.entities.button_bars[0].clone();
    here.name = "Mine".into();
    install.save(&here);
    bundle
        .entities
        .button_bars
        .extend((0..ImportRisks::LISTED).map(|number| bar(&format!("bar {number}"), "x")));
    let target = ImportTarget::new(&install.stores, &NoScriptEngine).with_script_settings(&scripts);
    let preview = ImportPreview::new(bundle, &target).expect("preview");
    let nothing = RiskChoices {
        conflicts: false,
        settings: false,
        scripts: false,
    };

    let kept = preview.risks(nothing);
    let all = preview.risks(EVERYTHING);

    assert_eq!((kept.listed.len(), kept.more), (ImportRisks::LISTED, 0));
    assert!(kept.lines().all(|line| line.starts_with("bar ")));
    assert_eq!(all.len(), ImportRisks::LISTED + 2);
}

#[test]
fn a_name_never_pushes_out_what_the_item_does() {
    let install = Install::new();
    let hidden = "\u{202e}".repeat(19);
    let long = "n".repeat(500);
    for name in [hidden.as_str(), &long, &"\u{202e}".repeat(500)] {
        let mut session = ssh_session(name, None);
        ssh_config(&mut session).options.forwards = Some(vec![PortForwardSpec::Remote {
            remote_bind_addr: "0.0.0.0".into(),
            remote_bind_port: 8080,
            local_host: "db".into(),
            local_port: 5432,
            allow_non_loopback_bind: true,
        }]);
        let bundle = ImportBundle {
            entities: Entities {
                sessions: vec![session],
                ..Entities::default()
            },
            ..ImportBundle::default()
        };
        let target = ImportTarget::new(&install.stores, &NoScriptEngine);
        let risks = ImportPreview::new(bundle, &target)
            .expect("preview")
            .risks(EVERYTHING);

        let line = risks.lines().next().expect("a line");
        let brief = risks.brief_lines().next().expect("a line");

        assert!(!line.contains('\u{202e}'), "{line}");
        assert!(line.chars().take(121).any(|c| c == ':'), "{line}");
        let shown: String = brief.chars().take(150).collect();
        assert!(
            shown
                .contains("…: forwards a port open to other computers: 0.0.0.0:8080 on the server"),
            "{shown}"
        );
    }
}
