//! Export and import of the protocol profiles: closure, renames, default pointers, credentials.

use transitus_core::model::ProtocolProfile;
use transitus_core::model::{
    AlgorithmChoice, CredentialChoice, FtpProtocolProfile, GatewayCredential,
    LocalShellProtocolProfile, PortForwardSpec, ProfileChoice, ProfileProtocol, ProtocolProfileId,
    ProxyChoice, RdpBarPosition, RdpChannelOverrides, RdpDisplayOverrides, RdpGateway,
    RdpGatewayChoice, RdpProtocolProfile, RdpSessionConfig, ScpProtocolProfile,
    SerialProtocolProfile, SftpProtocolProfile, SshProtocolProfile, TabTitle, TabTitleMode,
    TelnetProtocolProfile, VncProtocolProfile,
};
use transitus_core::profiles::protocol::ProtocolDefaults;

use super::*;
use crate::bundle::DefaultPointer;

/// The sample plus an SSH profile that names every kind of item a profile can (the three
/// terminal-side profiles, an algorithm profile, a credential and a jump host with a profile of
/// its own), a top-level session that uses it, and one that names none.
pub(super) struct Linked {
    sample: Sample,
    profile: SshProtocolProfile,
    jump_profile: SshProtocolProfile,
    app: Session,
    bare: Session,
    login: CredentialRef,
    hop: CredentialRef,
}

impl Linked {
    fn seed(install: &mut Install) -> Self {
        let sample = Sample::seed(install);
        let put = |vault: &mut Vault, text: &str| {
            let entry = VaultEntry::new(EntryKind::Password(Secret::new(text.to_owned())));
            vault.put_entry(&entry).expect("put entry");
            entry.id
        };
        let login = put(&mut install.vault, "profile login");
        let hop = put(&mut install.vault, "hop password");

        let mut jump_profile = SshProtocolProfile::empty("Jump".into());
        jump_profile.connect_through.connect_through = Some(ProxyChoice::Via(ProxyRef::http(
            "hop.example",
            3128,
            Some(hop),
        )));
        let mut jump = sample.jump.clone();
        jump.protocol_profile = Some(jump_profile.id);
        install.save(&jump);

        let mut profile = SshProtocolProfile::empty("Prod SSH".into());
        profile.terminal.color_profile = Some(ProfileChoice::Use(sample.color.id));
        profile.terminal.highlight_profile = Some(ProfileChoice::Use(sample.highlight.id));
        profile.keepalive.keepalive = Some(ProfileChoice::Use(sample.keepalive.id));
        profile.ssh.algorithms = Some(AlgorithmChoice::Profile(sample.ssh_profile.id));
        profile.login.credential = Some(CredentialChoice::Use(login));
        profile.connect_through.connect_through =
            Some(ProxyChoice::Via(ProxyRef::Session(jump.id)));
        install.save(&profile);
        install.save(&jump_profile);

        let mut app = ssh_session("app", None);
        app.protocol_profile = Some(profile.id);
        app.terminal.color_profile = Some(ProfileChoice::Use(sample.color.id));
        install.save(&app);
        let bare = ssh_session("bare", None);
        install.save(&bare);
        Self {
            sample: Sample { jump, ..sample },
            profile,
            jump_profile,
            app,
            bare,
            login,
            hop,
        }
    }

    fn only(&self, session: &Session) -> Selection {
        Selection {
            sessions: vec![session.id],
            ..Selection::default()
        }
    }
}

/// A tab text choice, which sets a unit on a profile of any kind.
fn named_tab() -> TabTitle {
    TabTitle {
        mode: TabTitleMode::Name,
        template: String::new(),
    }
}

fn ids<T: Entity>(items: &[T]) -> HashSet<Uuid> {
    items.iter().map(|item| item.item().id).collect()
}

#[test]
fn a_session_brings_its_profile_and_everything_the_profile_reaches() {
    let mut source = Install::new();
    let linked = Linked::seed(&mut source);
    let selection = Selection {
        include_credentials: true,
        ..linked.only(&linked.app)
    };

    let bundle = Exporter::new(&source.stores)
        .with_vault(&source.vault)
        .bundle(&selection)
        .expect("bundle");

    let entities = &bundle.entities;
    assert_eq!(
        ids(&entities.sessions),
        HashSet::from([linked.app.id.0, linked.sample.jump.id.0]),
        "the jump host of the profile comes with its own closure"
    );
    assert_eq!(
        ids(&entities.ssh_protocol_profiles),
        HashSet::from([linked.profile.id.0, linked.jump_profile.id.0])
    );
    assert_eq!(
        ids(&entities.color_profiles),
        HashSet::from([linked.sample.color.id.0])
    );
    assert_eq!(
        ids(&entities.highlight_profiles),
        HashSet::from([linked.sample.highlight.id.0])
    );
    assert_eq!(
        ids(&entities.keepalive_profiles),
        HashSet::from([linked.sample.keepalive.id.0])
    );
    assert_eq!(
        ids(&entities.ssh_config_profiles),
        HashSet::from([linked.sample.ssh_profile.id.0])
    );
    assert!(entities.button_bars.is_empty() && entities.protocol_defaults.is_none());
    let credentials: HashSet<CredentialRef> =
        bundle.credentials.iter().map(|entry| entry.id).collect();
    assert_eq!(
        credentials,
        HashSet::from([linked.login, linked.hop, linked.sample.proxy_credential]),
        "the login of the profile, the hop of the jump profile and the proxy of the jump session"
    );
}

#[test]
fn profile_credentials_are_exported_only_on_request() {
    let mut source = Install::new();
    let linked = Linked::seed(&mut source);

    let bundle = Exporter::new(&source.stores)
        .bundle(&linked.only(&linked.app))
        .expect("bundle");

    assert!(bundle.credentials.is_empty());
    let exported = bundle
        .entities
        .ssh_protocol_profiles
        .iter()
        .find(|profile| profile.id == linked.profile.id)
        .expect("profile");
    assert_eq!(
        exported.login.credential,
        Some(CredentialChoice::Use(linked.login)),
        "the reference stays, the secret does not"
    );
}

#[test]
fn a_round_trip_with_renames_keeps_every_reference_consistent() {
    let mut source = Install::new();
    let linked = Linked::seed(&mut source);
    let file = source.export(&Selection {
        include_credentials: true,
        ..linked.only(&linked.app)
    });

    let mut target = Install::new();
    // The same ids with other content: each of these is a conflict that gets a copy.
    target.save(&SshProtocolProfile {
        name: "local profile".into(),
        ..linked.profile.clone()
    });
    target.save(&SshProtocolProfile {
        name: "local jump profile".into(),
        ..linked.jump_profile.clone()
    });
    target.save(&ColorProfile {
        name: "local color".into(),
        ..linked.sample.color.clone()
    });
    target.save(&SshConfigProfile {
        name: "local algorithms".into(),
        ..linked.sample.ssh_profile.clone()
    });
    target.save(&Session {
        name: "local jump".into(),
        ..linked.sample.jump.clone()
    });

    let report = target
        .import(&file, &Resolutions::all(ConflictResolution::Rename))
        .expect("import");

    assert_eq!(report.renamed.len(), 5);
    let new_id = |item: ItemRef| {
        report
            .renamed
            .iter()
            .find(|renamed| renamed.from == item)
            .map(|renamed| renamed.to.id)
            .expect("renamed")
    };
    let profile_id = new_id(linked.profile.item());
    let jump_profile_id = new_id(linked.jump_profile.item());
    let color_id = new_id(linked.sample.color.item());
    let algorithm_id = new_id(linked.sample.ssh_profile.item());
    let jump_id = new_id(linked.sample.jump.item());

    let copy = target
        .stores
        .ssh_protocol_profiles
        .load(ProtocolProfileId(profile_id))
        .expect("profile copy")
        .into_value();
    assert_eq!(copy.name, format!("Prod SSH{RENAMED_SUFFIX}"));
    assert_eq!(
        copy.terminal.color_profile,
        Some(ProfileChoice::Use(ColorProfileId(color_id)))
    );
    assert_eq!(
        copy.terminal.highlight_profile,
        Some(ProfileChoice::Use(linked.sample.highlight.id)),
        "a profile that was not renamed keeps its id"
    );
    assert_eq!(
        copy.keepalive.keepalive,
        Some(ProfileChoice::Use(linked.sample.keepalive.id))
    );
    assert_eq!(
        copy.ssh.algorithms,
        Some(AlgorithmChoice::Profile(SshConfigProfileId(algorithm_id)))
    );
    assert_eq!(
        copy.connect_through.connect_through,
        Some(ProxyChoice::Via(ProxyRef::Session(SessionId(jump_id))))
    );
    assert_eq!(
        copy.login.credential,
        Some(CredentialChoice::Use(linked.login))
    );

    let app = target.load(&linked.app).expect("app");
    assert_eq!(app.protocol_profile, Some(ProtocolProfileId(profile_id)));
    assert_eq!(
        app.terminal.color_profile,
        Some(ProfileChoice::Use(ColorProfileId(color_id))),
        "the terminal reference of a session is remapped too"
    );
    let jump = target
        .stores
        .sessions
        .load(SessionId(jump_id))
        .expect("jump copy")
        .into_value();
    assert_eq!(
        jump.protocol_profile,
        Some(ProtocolProfileId(jump_profile_id))
    );
    assert_eq!(password(&target.vault, linked.login), "profile login");
    assert_eq!(password(&target.vault, linked.hop), "hop password");
}

#[test]
fn an_unticked_category_still_brings_the_profile_a_session_uses() {
    let mut source = Install::new();
    let linked = Linked::seed(&mut source);
    let mut other = SshProtocolProfile::empty("Unused".into());
    other.tab_title.tab_title = named_tab();
    source.save(&other);

    let used = Exporter::new(&source.stores)
        .bundle(&linked.only(&linked.app))
        .expect("bundle");
    assert!(!ids(&used.entities.ssh_protocol_profiles).contains(&other.id.0));

    let everything = Selection::everything(&source.stores).expect("everything");
    let backup = Exporter::new(&source.stores)
        .bundle(&everything)
        .expect("backup");
    assert_eq!(
        ids(&backup.entities.ssh_protocol_profiles),
        HashSet::from([linked.profile.id.0, linked.jump_profile.id.0, other.id.0])
    );
}

#[test]
fn the_rdp_action_bar_position_of_a_profile_travels_in_an_export() {
    let source = Install::new();
    let mut rdp = RdpProtocolProfile::empty("Bar on the right".into());
    rdp.rdp.action_bar_position = Some(RdpBarPosition::Right);
    source.save(&rdp);
    let file = source.export(&Selection::everything(&source.stores).expect("everything"));

    let mut target = Install::new();
    target.import(&file, &Resolutions::new()).expect("import");

    assert_eq!(target.load(&rdp), Some(rdp));
}

#[test]
fn a_full_backup_holds_every_kind_of_protocol_profile() {
    let source = Install::new();
    let mut ssh = SshProtocolProfile::empty("a".into());
    let mut sftp = SftpProtocolProfile::empty("b".into());
    let mut scp = ScpProtocolProfile::empty("c".into());
    let mut telnet = TelnetProtocolProfile::empty("d".into());
    let mut serial = SerialProtocolProfile::empty("e".into());
    let mut rdp = RdpProtocolProfile::empty("f".into());
    let mut vnc = VncProtocolProfile::empty("g".into());
    let mut ftp = FtpProtocolProfile::empty("h".into());
    let mut local = LocalShellProtocolProfile::empty("i".into());
    // A profile that sets nothing is not part of a backup, so each one sets its tab text.
    ssh.tab_title.tab_title = named_tab();
    sftp.tab_title.tab_title = named_tab();
    scp.tab_title.tab_title = named_tab();
    telnet.tab_title.tab_title = named_tab();
    serial.tab_title.tab_title = named_tab();
    rdp.tab_title.tab_title = named_tab();
    vnc.tab_title.tab_title = named_tab();
    ftp.tab_title.tab_title = named_tab();
    local.tab_title.tab_title = named_tab();
    source.save(&ssh);
    source.save(&sftp);
    source.save(&scp);
    source.save(&telnet);
    source.save(&serial);
    source.save(&rdp);
    source.save(&vnc);
    source.save(&ftp);
    source.save(&local);
    let file = source.export(&Selection::everything(&source.stores).expect("everything"));

    let mut target = Install::new();
    let report = target.import(&file, &Resolutions::new()).expect("import");

    assert_eq!(report.added.len(), ProfileProtocol::ALL.len());
    assert!(
        report
            .added
            .iter()
            .all(|item| item.kind == ItemKind::ProtocolProfile)
    );
    assert_eq!(target.load(&ssh), Some(ssh));
    assert_eq!(target.load(&serial), Some(serial));
    assert_eq!(target.load(&ftp), Some(ftp));
    assert_eq!(target.load(&local), Some(local));
    let everything = Selection::everything(&target.stores).expect("everything");
    let bundle = Exporter::new(&target.stores)
        .bundle(&everything)
        .expect("bundle");
    let mut labels = bundle.entities.protocol_profile_labels();
    labels.sort();
    assert_eq!(
        labels,
        [
            "FTP: h",
            "Local shell: i",
            "RDP: f",
            "SCP: c",
            "SFTP: b",
            "SSH: a",
            "Serial: e",
            "Telnet: d",
            "VNC: g"
        ]
    );
}

#[test]
fn a_session_that_names_no_profile_brings_the_default_when_profiles_are_selected() {
    let mut source = Install::new();
    let linked = Linked::seed(&mut source);
    let default = SshProtocolProfile::empty("Default".into());
    source.save(&default);
    source
        .stores
        .set_default_profile(ProfileProtocol::Ssh, Some(default.id))
        .expect("default");
    let with_profiles = Selection {
        protocol_profiles: vec![ProfileRef {
            protocol: ProfileProtocol::Ssh,
            id: linked.jump_profile.id,
        }],
        ..linked.only(&linked.bare)
    };

    let bundle = Exporter::new(&source.stores)
        .bundle(&with_profiles)
        .expect("bundle");
    assert_eq!(
        ids(&bundle.entities.ssh_protocol_profiles),
        HashSet::from([default.id.0, linked.jump_profile.id.0])
    );

    let without = Exporter::new(&source.stores)
        .bundle(&linked.only(&linked.bare))
        .expect("bundle");
    assert!(without.entities.ssh_protocol_profiles.is_empty());
    assert!(without.entities.protocol_defaults.is_none());
}

#[test]
fn a_built_in_or_deleted_profile_a_session_names_is_left_out() {
    let source = Install::new();
    let mut builtin = ssh_session("builtin", None);
    builtin.protocol_profile = Some(ProfileProtocol::Ssh.builtin_id());
    let mut gone = ssh_session("gone", None);
    gone.protocol_profile = Some(ProtocolProfileId::random());
    source.save(&builtin);
    source.save(&gone);
    let everything = Selection::everything(&source.stores).expect("everything");

    let bundle = Exporter::new(&source.stores)
        .bundle(&everything)
        .expect("bundle");

    assert_eq!(bundle.entities.sessions.len(), 2);
    assert!(bundle.entities.protocol_profiles().is_empty());
    let asked = Selection {
        protocol_profiles: vec![ProfileRef {
            protocol: ProfileProtocol::Ssh,
            id: ProfileProtocol::Ssh.builtin_id(),
        }],
        ..Selection::default()
    };
    assert!(Exporter::new(&source.stores).bundle(&asked).is_err());
}

pub(super) fn defaults_source() -> (Install, Linked, RdpProtocolProfile) {
    let mut source = Install::new();
    let linked = Linked::seed(&mut source);
    let mut rdp = RdpProtocolProfile::empty("Office RDP".into());
    rdp.tab_title.tab_title = named_tab();
    source.save(&rdp);
    for (protocol, id) in [
        (ProfileProtocol::Ssh, linked.profile.id),
        (ProfileProtocol::Rdp, rdp.id),
    ] {
        source
            .stores
            .set_default_profile(protocol, Some(id))
            .expect("default");
    }
    (source, linked, rdp)
}

fn defaults_of(install: &Install) -> [Option<ProtocolProfileId>; 2] {
    [ProfileProtocol::Ssh, ProfileProtocol::Rdp]
        .map(|protocol| install.stores.default_profile(protocol).expect("default"))
}

#[test]
fn default_pointers_apply_only_when_the_user_opts_in() {
    let (source, linked, rdp) = defaults_source();
    let file = source.export(&Selection::everything(&source.stores).expect("everything"));

    let mut plain = Install::new();
    let kept = SshProtocolProfile::empty("Mine".into());
    plain.save(&kept);
    plain
        .stores
        .set_default_profile(ProfileProtocol::Ssh, Some(kept.id))
        .expect("default");
    let preview = plain.preview(&file).expect("preview");
    assert!(preview.has_default_profiles());
    preview
        .apply(&Resolutions::new(), &mut plain.target())
        .expect("import");
    assert_eq!(defaults_of(&plain), [Some(kept.id), None]);
    assert_eq!(
        plain.load(&linked.profile),
        Some(linked.profile.clone()),
        "without the option the imported default is a normal profile"
    );

    let mut adopting = Install::new();
    let mut preview = adopting.preview(&file).expect("preview");
    preview.make_imported_defaults(true);
    preview
        .apply(&Resolutions::new(), &mut adopting.target())
        .expect("import");
    assert_eq!(
        defaults_of(&adopting),
        [Some(linked.profile.id), Some(rdp.id)]
    );
}

#[test]
fn a_renamed_default_profile_becomes_the_default_under_its_new_id() {
    let (source, linked, rdp) = defaults_source();
    let file = source.export(&Selection::everything(&source.stores).expect("everything"));
    let mut target = Install::new();
    target.save(&SshProtocolProfile {
        name: "local".into(),
        ..linked.profile.clone()
    });

    let mut preview = target.preview(&file).expect("preview");
    preview.make_imported_defaults(true);
    let report = preview
        .apply(
            &Resolutions::all(ConflictResolution::Rename),
            &mut target.target(),
        )
        .expect("import");

    let copy = report
        .renamed
        .iter()
        .find(|renamed| renamed.from == linked.profile.item())
        .expect("renamed")
        .to
        .id;
    assert_eq!(
        defaults_of(&target),
        [Some(ProtocolProfileId(copy)), Some(rdp.id)]
    );
}

#[test]
fn a_default_pointer_must_name_a_profile_of_its_protocol_in_the_file() {
    let (source, linked, _) = defaults_source();
    let file = source.export(&linked.only(&linked.bare));
    let mut bundle = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&file)
        .expect("parse");
    assert!(bundle.entities.protocol_defaults.is_none());
    let mut defaults = ProtocolDefaults::default();
    defaults.set(ProfileProtocol::Ssh, Some(ProtocolProfileId::random()));
    defaults.set(ProfileProtocol::Rdp, Some(linked.profile.id));
    bundle.entities.protocol_defaults = Some(defaults);
    bundle
        .entities
        .ssh_protocol_profiles
        .push(linked.profile.clone());

    let pointers: Vec<DefaultPointer> = bundle.entities.default_pointers();

    assert!(
        pointers.is_empty(),
        "an unknown profile and a profile of another protocol are ignored"
    );
}

#[test]
fn a_bundle_without_protocol_profiles_is_written_without_their_keys() {
    let mut source = Install::new();
    let sample = Sample::seed(&mut source);

    let bundle = Exporter::new(&source.stores)
        .bundle(&sample.selection())
        .expect("bundle");
    let json = serde_json::to_string(&bundle.entities).expect("json");

    assert!(!json.contains("protocol_profiles") && !json.contains("protocol_defaults"));
    assert_eq!(
        serde_json::to_string(&Entities::default()).expect("json"),
        r#"{"folders":[],"sessions":[],"color_profiles":[],"highlight_profiles":[],"keepalive_profiles":[],"ssh_config_profiles":[],"button_bars":[]}"#
    );
}

#[test]
fn a_profile_id_may_not_repeat_across_kinds_or_be_a_built_in_one() {
    let shared = SshProtocolProfile::empty("ssh".into());
    let mut duplicate = RdpProtocolProfile::empty("rdp".into());
    duplicate.id = shared.id;
    let bundle = ImportBundle {
        entities: Entities {
            ssh_protocol_profiles: vec![shared.clone()],
            rdp_protocol_profiles: vec![duplicate],
            ..Entities::default()
        },
        ..ImportBundle::default()
    };
    assert!(matches!(
        bundle.validate(),
        Err(ImportError::DuplicateId(item))
            if item == ItemRef { kind: ItemKind::ProtocolProfile, id: shared.id.0 }
    ));

    let mut shadow = SshProtocolProfile::empty("shadow".into());
    shadow.id = ProfileProtocol::Ssh.builtin_id();
    let bundle = ImportBundle {
        entities: Entities {
            ssh_protocol_profiles: vec![shadow],
            ..Entities::default()
        },
        ..ImportBundle::default()
    };
    assert!(matches!(bundle.validate(), Err(ImportError::Invalid(_))));

    let mut old = SshProtocolProfile::empty("old".into());
    old.schema_version = 0;
    let bundle = ImportBundle {
        entities: Entities {
            ssh_protocol_profiles: vec![old],
            ..Entities::default()
        },
        ..ImportBundle::default()
    };
    assert!(matches!(
        bundle.validate(),
        Err(ImportError::SchemaVersion { found: 0, .. })
    ));
}

fn dynamic_forward(port: u16, credential: CredentialRef) -> PortForwardSpec {
    PortForwardSpec::Dynamic {
        bind_addr: "127.0.0.1".into(),
        bind_port: port,
        allow_non_loopback_bind: false,
        socks_auth_required: true,
        credential: Some(credential),
    }
}

#[test]
fn credential_references_in_profiles_are_cleared_and_listed() {
    let (left_out, kept) = (CredentialRef::random(), CredentialRef::random());
    let mut ssh = SshProtocolProfile::empty("Prod".into());
    ssh.login.credential = Some(CredentialChoice::Use(left_out));
    ssh.connect_through.connect_through = Some(ProxyChoice::Via(ProxyRef::socks(
        "proxy.example",
        1080,
        Some(left_out),
    )));
    ssh.ssh_extras.forwards = Some(vec![
        dynamic_forward(1080, left_out),
        dynamic_forward(1081, kept),
    ]);
    let mut rdp = RdpProtocolProfile::empty("Office".into());
    rdp.login.credential = Some(CredentialChoice::Use(kept));
    let mut serial = SerialProtocolProfile::empty("Console".into());
    serial.login.credential = Some(CredentialChoice::Use(left_out));
    let mut bundle = ImportBundle {
        entities: Entities {
            ssh_protocol_profiles: vec![ssh],
            rdp_protocol_profiles: vec![rdp],
            serial_protocol_profiles: vec![serial],
            ..Entities::default()
        },
        ..ImportBundle::default()
    };

    let unmapped = bundle.without_credential_refs(&HashSet::from([left_out]));

    let entities = &bundle.entities;
    let ssh = &entities.ssh_protocol_profiles[0];
    assert_eq!(ssh.login.credential, Some(CredentialChoice::None));
    assert_eq!(
        ssh.connect_through.connect_through,
        Some(ProxyChoice::Via(ProxyRef::socks(
            "proxy.example",
            1080,
            None
        )))
    );
    let forwards = ssh.ssh_extras.forwards.as_ref().expect("forwards");
    assert_eq!(forwards[0].socks_credential(), None);
    assert_eq!(forwards[1].socks_credential(), Some(kept));
    assert_eq!(
        entities.rdp_protocol_profiles[0].login.credential,
        Some(CredentialChoice::Use(kept))
    );
    assert_eq!(
        entities.serial_protocol_profiles[0].login.credential,
        Some(CredentialChoice::None)
    );
    let listed: Vec<&str> = unmapped.iter().map(|field| field.item.as_str()).collect();
    assert_eq!(
        listed,
        ["SSH: Prod", "SSH: Prod", "SSH: Prod", "Serial: Console"]
    );
}

/// A kind that gains a place for a credential must be cleared there too: whatever a profile
/// reports as its credentials, leaving the entry out empties.
#[test]
fn every_credential_a_profile_reports_can_be_cleared() {
    let held = CredentialRef::random();
    macro_rules! profile_of {
        ($ty:ident) => {{
            let mut profile = $ty::empty("p".into());
            profile.login.credential = Some(CredentialChoice::Use(held));
            profile
        }};
    }
    let hop = || Some(ProxyChoice::Via(ProxyRef::http("h", 1, Some(held))));
    let mut ssh = profile_of!(SshProtocolProfile);
    ssh.connect_through.connect_through = hop();
    ssh.ssh_extras.forwards = Some(vec![dynamic_forward(1080, held)]);
    let mut sftp = profile_of!(SftpProtocolProfile);
    sftp.connect_through.connect_through = hop();
    let mut scp = profile_of!(ScpProtocolProfile);
    scp.connect_through.connect_through = hop();
    let mut telnet = profile_of!(TelnetProtocolProfile);
    telnet.connect_through.connect_through = hop();
    let mut rdp = profile_of!(RdpProtocolProfile);
    rdp.connect_through.connect_through = hop();
    rdp.rdp.gateway = Some(RdpGatewayChoice::Via(RdpGateway {
        host: "gw.example.com".into(),
        port: None,
        credential: GatewayCredential::Use(held),
        usage: Default::default(),
        transport: Default::default(),
    }));
    let mut vnc = profile_of!(VncProtocolProfile);
    vnc.connect_through.connect_through = hop();
    let mut ftp = profile_of!(FtpProtocolProfile);
    ftp.connect_through.connect_through = hop();
    let mut bundle = ImportBundle {
        entities: Entities {
            ssh_protocol_profiles: vec![ssh],
            sftp_protocol_profiles: vec![sftp],
            scp_protocol_profiles: vec![scp],
            telnet_protocol_profiles: vec![telnet],
            serial_protocol_profiles: vec![profile_of!(SerialProtocolProfile)],
            rdp_protocol_profiles: vec![rdp],
            vnc_protocol_profiles: vec![vnc],
            ftp_protocol_profiles: vec![ftp],
            ..Entities::default()
        },
        ..ImportBundle::default()
    };
    let profiles = bundle.entities.protocol_profiles();
    // Every kind but the local shell, which holds no credential.
    assert_eq!(profiles.len(), ProfileProtocol::ALL.len() - 1);
    assert!(
        profiles
            .iter()
            .all(|profile| profile.credentials().contains(&held))
    );

    bundle.without_credential_refs(&HashSet::from([held]));

    for profile in bundle.entities.protocol_profiles() {
        assert!(profile.credentials().is_empty(), "{:?}", profile.protocol());
    }
}

#[test]
fn a_session_exports_the_logins_of_its_dynamic_forwards() {
    let mut source = Install::new();
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("socks secret".into())));
    source.vault.put_entry(&entry).expect("put entry");
    let mut session = ssh_session("tunnel", None);
    ssh_config(&mut session).options.forwards = Some(vec![dynamic_forward(1080, entry.id)]);
    source.save(&session);
    let selection = Selection {
        sessions: vec![session.id],
        include_credentials: true,
        ..Selection::default()
    };

    let bundle = Exporter::new(&source.stores)
        .with_vault(&source.vault)
        .bundle(&selection)
        .expect("bundle");

    let exported: Vec<_> = bundle.credentials.iter().map(|entry| entry.id).collect();
    assert_eq!(exported, [entry.id]);
}

#[test]
fn session_dynamic_forward_logins_are_cleared_and_listed() {
    let (left_out, kept) = (CredentialRef::random(), CredentialRef::random());
    let mut session = ssh_session("tunnel", None);
    ssh_config(&mut session).options.forwards = Some(vec![
        dynamic_forward(1080, left_out),
        dynamic_forward(1081, kept),
    ]);
    let mut bundle = ImportBundle {
        entities: Entities {
            sessions: vec![session],
            ..Entities::default()
        },
        ..ImportBundle::default()
    };

    let unmapped = bundle.without_credential_refs(&HashSet::from([left_out]));

    let forwards = ssh_config(&mut bundle.entities.sessions[0])
        .options
        .forwards
        .clone()
        .expect("forwards");
    assert_eq!(forwards[0].socks_credential(), None);
    assert_eq!(forwards[1].socks_credential(), Some(kept));
    let listed: Vec<(&str, &str)> = unmapped
        .iter()
        .map(|field| (field.item.as_str(), field.field.as_str()))
        .collect();
    assert_eq!(listed, [("tunnel", "credential")]);
}

/// An RDP session whose gateway signs in with `credential`.
fn gateway_session(name: &str, credential: GatewayCredential) -> Session {
    let mut session = ssh_session(name, None);
    session.protocol = ProtocolConfig::Rdp(RdpSessionConfig {
        host: format!("{name}.example"),
        port: None,
        display: RdpDisplayOverrides::default(),
        credential: None,
        proxy: None,
        security: None,
        connect_timeout_secs: None,
        connect_attempts: None,
        channels: RdpChannelOverrides::default(),
        action_bar: None,
        action_bar_position: None,
        gateway: Some(RdpGatewayChoice::Via(RdpGateway {
            host: "gw.example.com".into(),
            port: None,
            credential,
            usage: Default::default(),
            transport: Default::default(),
        })),
    });
    session
}

#[test]
fn a_session_exports_the_vault_entry_of_its_rd_gateway_and_only_that() {
    let mut source = Install::new();
    let entry = VaultEntry::new(EntryKind::Password(Secret::new("gateway secret".into())));
    source.vault.put_entry(&entry).expect("put entry");
    let used = gateway_session("office", GatewayCredential::Use(entry.id));
    let shared = gateway_session("shared", GatewayCredential::SameAsSession);
    source.save(&used);
    source.save(&shared);
    let export = |sessions: Vec<SessionId>| {
        let selection = Selection {
            sessions,
            include_credentials: true,
            ..Selection::default()
        };
        Exporter::new(&source.stores)
            .with_vault(&source.vault)
            .bundle(&selection)
            .expect("bundle")
    };

    let ids = |bundle: &ImportBundle| bundle.credentials.iter().map(|e| e.id).collect::<Vec<_>>();
    assert_eq!(ids(&export(vec![used.id])), [entry.id]);
    assert!(ids(&export(vec![shared.id])).is_empty());
}

#[test]
fn a_gateway_credential_left_out_becomes_ask_and_is_listed() {
    let (left_out, kept) = (CredentialRef::random(), CredentialRef::random());
    let asking = gateway_session("asks", GatewayCredential::Ask);
    let mut bundle = ImportBundle {
        entities: Entities {
            sessions: vec![
                gateway_session("office", GatewayCredential::Use(left_out)),
                gateway_session("branch", GatewayCredential::Use(kept)),
                asking.clone(),
            ],
            ..Entities::default()
        },
        ..ImportBundle::default()
    };

    let unmapped = bundle.without_credential_refs(&HashSet::from([left_out]));

    let gateways: Vec<GatewayCredential> = bundle
        .entities
        .sessions
        .iter()
        .map(|session| session.protocol.rdp_gateway().expect("gateway").credential)
        .collect();
    assert_eq!(
        gateways,
        [
            GatewayCredential::Ask,
            GatewayCredential::Use(kept),
            GatewayCredential::Ask
        ],
        "an explicit ask, never the session login"
    );
    assert_eq!(bundle.entities.sessions[2], asking);
    let listed: Vec<(&str, &str)> = unmapped
        .iter()
        .map(|field| (field.item.as_str(), field.field.as_str()))
        .collect();
    assert_eq!(listed, [("office", "credential")]);
}

/// The empty "Default" profile of every protocol and its default pointer, as a fresh install
/// has them.
fn seed_empty_defaults(install: &Install) -> Vec<ProtocolProfileId> {
    let mut ids = Vec::new();
    macro_rules! seed {
        ($($kind:ident),*) => {$(
            let default = $kind::empty("Default".into());
            install.save(&default);
            install
                .stores
                .set_default_profile(default.protocol(), Some(default.id))
                .expect("default");
            ids.push(default.id);
        )*};
    }
    seed!(
        SshProtocolProfile,
        SftpProtocolProfile,
        ScpProtocolProfile,
        TelnetProtocolProfile,
        SerialProtocolProfile,
        RdpProtocolProfile,
        VncProtocolProfile,
        FtpProtocolProfile,
        LocalShellProtocolProfile
    );
    ids
}

#[test]
fn a_full_backup_leaves_out_the_empty_defaults_and_their_pointers() {
    let source = Install::new();
    let defaults = seed_empty_defaults(&source);
    assert_eq!(defaults.len(), ProfileProtocol::ALL.len());
    let everything = Selection::everything(&source.stores).expect("everything");
    assert!(everything.protocol_profiles.is_empty());

    let bundle = Exporter::new(&source.stores)
        .bundle(&everything)
        .expect("bundle");

    assert!(bundle.entities.protocol_profiles().is_empty());
    assert!(bundle.entities.protocol_defaults.is_none());
}

#[test]
fn an_empty_default_is_not_pulled_back_by_a_session_that_names_no_profile() {
    let source = Install::new();
    seed_empty_defaults(&source);
    let mut custom = SshProtocolProfile::empty("Custom".into());
    custom.tab_title.tab_title = named_tab();
    source.save(&custom);
    source.save(&ssh_session("bare", None));

    let bundle = Exporter::new(&source.stores)
        .bundle(&Selection::everything(&source.stores).expect("everything"))
        .expect("bundle");

    assert_eq!(
        ids(&bundle.entities.ssh_protocol_profiles),
        HashSet::from([custom.id.0])
    );
    assert_eq!(bundle.entities.protocol_profiles().len(), 1);
    assert!(bundle.entities.protocol_defaults.is_none());
}

#[test]
fn a_profile_with_a_unit_set_or_a_session_naming_it_is_kept_whatever_it_is_called() {
    let source = Install::new();
    seed_empty_defaults(&source);
    let mut set = TelnetProtocolProfile::empty("Default".into());
    set.endpoint.port = Some(2323);
    let named = SshProtocolProfile::empty("Pinned".into());
    let unused = VncProtocolProfile::empty("Unused".into());
    source.save(&set);
    source.save(&named);
    source.save(&unused);
    let mut user = ssh_session("pinned user", None);
    user.protocol_profile = Some(named.id);
    source.save(&user);

    let bundle = Exporter::new(&source.stores)
        .bundle(&Selection::everything(&source.stores).expect("everything"))
        .expect("bundle");

    let mut labels = bundle.entities.protocol_profile_labels();
    labels.sort();
    assert_eq!(labels, ["SSH: Pinned", "Telnet: Default"]);
}

#[test]
fn a_profile_that_cannot_be_read_stays_selected() {
    let source = Install::new();
    let mut broken = SshProtocolProfile::empty("Broken".into());
    broken.tab_title.tab_title = named_tab();
    source.save(&broken);
    let file = format!("{}.toml", broken.id.0);
    let mut pending = vec![source._dir.path().to_owned()];
    let mut path = None;
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).expect("read dir").flatten() {
            if entry.path().is_dir() {
                pending.push(entry.path());
            } else if entry.file_name().to_string_lossy() == file {
                path = Some(entry.path());
            }
        }
    }
    std::fs::write(path.expect("the profile file"), "not toml = = =").expect("corrupt");

    let everything = Selection::everything(&source.stores).expect("everything");

    assert_eq!(
        everything.protocol_profiles,
        [ProfileRef {
            protocol: ProfileProtocol::Ssh,
            id: broken.id
        }]
    );
    assert!(
        Exporter::new(&source.stores).bundle(&everything).is_err(),
        "the export reports it"
    );
}

#[test]
fn importing_a_backup_adds_no_extra_default_profiles() {
    let source = Install::new();
    seed_empty_defaults(&source);
    let pinned = SshProtocolProfile::empty("Pinned".into());
    source.save(&pinned);
    let mut pinned_user = ssh_session("pinned user", None);
    pinned_user.protocol_profile = Some(pinned.id);
    source.save(&pinned_user);
    let file = source.export(&Selection::everything(&source.stores).expect("everything"));

    let mut target = Install::new();
    let own = seed_empty_defaults(&target);
    let report = target.import(&file, &Resolutions::new()).expect("import");

    let mut added: Vec<_> = report.added.iter().map(|item| item.kind).collect();
    added.sort_by_key(|kind| format!("{kind:?}"));
    assert_eq!(added, [ItemKind::ProtocolProfile, ItemKind::Session]);
    assert_eq!(
        target.count::<SshProtocolProfile>(),
        2,
        "its own default and Pinned"
    );
    assert_eq!(
        target.load(&pinned_user).map(|s| s.protocol_profile),
        Some(Some(pinned.id))
    );
    assert_eq!(
        target
            .stores
            .default_profile(ProfileProtocol::Ssh)
            .expect("default"),
        Some(own[0]),
        "its defaults are untouched"
    );
}
