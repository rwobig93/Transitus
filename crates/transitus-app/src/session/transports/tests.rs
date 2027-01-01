use transitus_core::model::{
    FolderId, InlineCompression, ProtocolConfig, Session, SessionId, SshOptionSettings,
    SshSessionConfig, SshSessionOptions, TerminalSettings, TransferMode, X11Mode, X11Settings,
};
use transitus_core::storage::TypedStore;
use transitus_ssh::forward::ForwardPolicy;
use transitus_ssh::jump::JumpHop;
use transitus_ssh::proxy::ProxyProtocol;
use transitus_ssh::verifier::PinnedHostKeys;

use super::super::prompt::PromptHub;
use super::*;

#[test]
fn the_sessions_method_comes_right_after_none() {
    assert_eq!(
        AuthFactory::order(&SshAuthMethod::Password).kinds(),
        [
            AuthMethodKind::None,
            AuthMethodKind::Password,
            AuthMethodKind::PublicKey,
            AuthMethodKind::GssapiWithMic,
            AuthMethodKind::KeyboardInteractive,
        ]
    );
    assert_eq!(
        AuthFactory::order(&SshAuthMethod::Agent).kinds()[..2],
        [AuthMethodKind::None, AuthMethodKind::PublicKey]
    );
}

#[test]
fn default_key_files_are_offered_only_when_they_exist() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("id_ed25519"), b"not a key").expect("write");
    let found: Vec<PathBuf> = existing_files(Some(dir.path()), &DEFAULT_KEYS).collect();
    assert_eq!(found, [dir.path().join("id_ed25519")]);
    assert_eq!(existing_files(None, &DEFAULT_KEYS).count(), 0);
}

fn factory(sources: AuthSources) -> AuthFactory {
    AuthFactory {
        sources,
        vault: VaultSlot::default(),
        unlock: None,
        counters: Arc::new(transitus_ssh::fido::MemoryCounterStore::new()),
        pkcs11_module: Shared::default(),
    }
}

#[test]
fn kerberos_delegates_the_ticket_only_when_the_session_asks() {
    let with_kerberos = factory(AuthSources {
        kerberos: true,
        ..AuthSources::prompts_only()
    });
    for delegate in [false, true] {
        let backend = with_kerberos
            .kerberos(delegate)
            .expect("kerberos is a source");
        assert_eq!(backend.config().delegate_credentials, delegate);
    }
    assert!(
        factory(AuthSources::prompts_only())
            .kerberos(true)
            .is_none(),
        "no Kerberos source, no backend"
    );
}

fn custom(profile: &AlgorithmProfile) -> InlineAlgorithms {
    let stored = profile.to_core();
    InlineAlgorithms {
        compression: InlineCompression::of_names(&stored.compression),
        kex: stored.kex,
        host_key_algorithms: stored.host_key_algorithms,
        ciphers: stored.ciphers,
        macs: stored.macs,
        allow_legacy: stored.allow_legacy,
    }
}

fn under(policy: AlgorithmPolicy) -> ProfileSet {
    ProfileSet {
        rules: AlgorithmRules {
            profiles: policy,
            ..AlgorithmRules::default()
        },
        ..ProfileSet::default()
    }
}

#[test]
fn a_custom_algorithm_set_wins_over_the_profile_and_is_validated() {
    let profiles = ProfileSet::default();
    let mut only_ctr = custom(&AlgorithmProfile::modern());
    only_ctr.ciphers = vec!["aes256-ctr".into()];

    let chosen = profiles
        .algorithms(Some(LEGACY_PROFILE), Some(&only_ctr))
        .expect("valid custom set");
    assert_eq!(chosen.name, AlgorithmProfile::INLINE_NAME);
    assert_eq!(chosen.cipher.len(), 1);

    only_ctr.ciphers = vec!["rot13".into()];
    let refused = profiles
        .algorithms(None, Some(&only_ctr))
        .expect_err("unknown cipher")
        .to_string();
    assert!(refused.contains("rot13"), "{refused}");
}

const LEGACY_PROFILE: SshConfigProfileId = transitus_ssh::profile::LEGACY_NETWORK_GEAR_PROFILE_ID;

#[test]
fn a_custom_algorithm_set_cannot_bypass_a_policy_forbidding_legacy_algorithms() {
    let profiles = under(AlgorithmPolicy {
        forbid_legacy: true,
        allowed_profiles: None,
    });
    let legacy = custom(&AlgorithmProfile::legacy_network_gear());

    let refused = profiles
        .algorithms(None, Some(&legacy))
        .expect_err("legacy custom set")
        .to_string();
    assert!(
        refused.contains("forbids legacy SSH algorithms")
            && refused.contains(AlgorithmProfile::INLINE_NAME),
        "{refused}"
    );
    assert!(
        profiles
            .algorithms(None, Some(&custom(&AlgorithmProfile::modern())))
            .is_ok()
    );
}

#[test]
fn a_custom_algorithm_set_cannot_bypass_the_allowed_profile_list() {
    let profiles = under(AlgorithmPolicy {
        forbid_legacy: false,
        allowed_profiles: Some(vec![transitus_ssh::profile::MODERN_PROFILE_ID]),
    });

    let refused = profiles
        .algorithms(None, Some(&custom(&AlgorithmProfile::modern())))
        .expect_err("a custom set is not an allowed profile")
        .to_string();
    assert!(
        refused.contains("does not allow SSH algorithm profile")
            && refused.contains(AlgorithmProfile::INLINE_NAME),
        "{refused}"
    );
    assert!(profiles.algorithms(None, None).is_ok(), "Modern is listed");
}

#[test]
fn a_prompt_only_registry_plans_password_after_none() {
    let factory = factory(AuthSources::prompts_only());
    let registry = factory.registry(
        &SshAuthMethod::Password,
        Some(CredentialRef::random()),
        false,
        None,
    );
    let kinds: Vec<AuthMethodKind> = registry.plan().iter().map(|m| m.kind()).collect();
    assert_eq!(
        kinds,
        [
            AuthMethodKind::None,
            AuthMethodKind::Password,
            AuthMethodKind::KeyboardInteractive
        ],
        "no vault: the stored password is not registered, the prompt is"
    );
    assert!(registry.signers().is_empty());
}

#[test]
fn the_sessions_smart_card_key_restricts_the_card_signer() {
    let mut factory = factory(AuthSources::prompts_only());
    factory.pkcs11_module = Some(PathBuf::from("no-such-module.so")).into();
    let choice = SmartCardKeyChoice {
        token_label: Some("work card".into()),
        key_label: Some("PIV AUTH".into()),
        key_id: Some("9a".into()),
        fingerprint: Some("SHA256:abc".into()),
    };

    let chosen = KeyFilter::from(&choice);
    assert_eq!(
        chosen,
        KeyFilter::default()
            .token_label("work card")
            .key_label("PIV AUTH")
            .key_id("9a")
            .fingerprint("SHA256:abc"),
        "every stored selector reaches the signer"
    );
    let signer = factory
        .pkcs11_signer(&chosen)
        .expect("a module is configured");
    assert_eq!(signer.filter(), &chosen);
    let any = factory
        .pkcs11_signer(&KeyFilter::default())
        .expect("a module");
    assert!(!any.filter().is_set(), "no choice offers every key");

    factory.pkcs11_module = None.into();
    assert!(factory.pkcs11_signer(&chosen).is_none());
}

fn stored_keepalive(dir: &Path, name: &str) -> KeepaliveProfile {
    let profile = KeepaliveProfile {
        id: KeepaliveProfileId::random(),
        name: name.into(),
        protocol_keepalive: None,
        protocol_keepalive_count_max: None,
        tcp_keepalive: None,
        custom: None,
        schema_version: KeepaliveProfile::SCHEMA_VERSION,
    };
    Profiles::<KeepaliveProfile>::open(dir)
        .expect("store")
        .store
        .save(&profile)
        .expect("save");
    profile
}

#[test]
fn the_sessions_keepalive_profile_wins_and_a_chain_takes_the_ssh_default_profiles() {
    use transitus_core::model::SshProtocolProfile;

    let dir = tempfile::tempdir().expect("tempdir");
    let default = stored_keepalive(dir.path(), "default");
    let chosen = stored_keepalive(dir.path(), "chosen");
    assert_eq!(
        ProfileSet::default_keepalive(dir.path()),
        Some(ProfileChoice::Off),
        "the built-in without an SSH default profile"
    );
    let mut ssh = SshProtocolProfile::empty("Default".to_owned());
    ssh.keepalive.keepalive = Some(ProfileChoice::Use(default.id));
    let mut profiles = Profiles::<SshProtocolProfile>::open(dir.path()).expect("open");
    profiles.store.save(&ssh).expect("save");
    profiles.set_default(Some(ssh.id)).expect("default");

    assert_eq!(
        ProfileSet::load(dir.path(), ProfileSet::default_keepalive(dir.path()), None).keepalive,
        Some(default),
        "the keepalive of the SSH default profile"
    );
    assert_eq!(
        ProfileSet::load(dir.path(), None, None).keepalive,
        None,
        "an unresolved choice gets no default here"
    );
    assert_eq!(
        ProfileSet::load(dir.path(), Some(ProfileChoice::Use(chosen.id)), None).keepalive,
        Some(chosen.clone())
    );
    assert_eq!(
        ProfileSet::load(
            dir.path(),
            Some(ProfileChoice::Use(KeepaliveProfileId::random())),
            None
        )
        .keepalive,
        None,
        "a choice that is gone, with no default to fall back on, sends no keepalive"
    );
    assert_eq!(
        ProfileSet::load(
            dir.path(),
            Some(ProfileChoice::Off),
            Some(ProfileChoice::Use(chosen.id))
        )
        .keepalive,
        None,
        "no keepalive, whatever the default"
    );
}

#[test]
fn a_keepalive_profile_that_is_gone_falls_back_to_the_protocol_defaults_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let default = stored_keepalive(dir.path(), "default");
    let gone = Some(ProfileChoice::Use(KeepaliveProfileId::random()));
    let fallback = Some(ProfileChoice::Use(default.id));

    let loaded = |choice, fallback| ProfileSet::load(dir.path(), choice, fallback).keepalive;

    assert_eq!(loaded(gone, fallback), Some(default.clone()));
    assert_eq!(
        loaded(gone, Some(ProfileChoice::Off)),
        None,
        "a default of off"
    );
    assert_eq!(loaded(gone, None), None, "a protocol without keepalive");
    assert_eq!(
        loaded(gone, Some(ProfileChoice::Use(KeepaliveProfileId::random()))),
        None,
        "the default's profile is gone too"
    );
    assert_eq!(
        loaded(Some(ProfileChoice::Off), fallback),
        None,
        "off stays off"
    );
    let unreadable = stored_keepalive(dir.path(), "unreadable");
    let path = TypedStore::<KeepaliveProfile>::open(dir.path(), 1)
        .expect("store")
        .dir()
        .join(format!("{}.toml", unreadable.id.0));
    std::fs::write(path, "not toml at all {{{").expect("write");
    assert_eq!(
        loaded(Some(ProfileChoice::Use(unreadable.id)), fallback),
        None,
        "an unreadable file does not fall back"
    );
}

#[test]
fn a_session_choice_applies_without_a_default() {
    let dir = tempfile::tempdir().expect("tempdir");
    let chosen = stored_keepalive(dir.path(), "chosen");

    assert_eq!(
        ProfileSet::load(dir.path(), Some(ProfileChoice::Use(chosen.id)), None).keepalive,
        Some(chosen)
    );
    assert_eq!(ProfileSet::load(dir.path(), None, None).keepalive, None);
}

#[test]
fn an_unreadable_ssh_profile_file_is_skipped_and_the_others_load() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ssh = Profiles::<SshConfigProfile>::open(dir.path()).expect("open");
    let mut good = AlgorithmProfile::modern().to_core();
    good.id = SshConfigProfileId::random();
    good.name = "good".into();
    ssh.store.save(&good).expect("save");
    let broken = TypedStore::<SshConfigProfile>::open(dir.path(), 1)
        .expect("store")
        .dir()
        .join(format!("{}.toml", SshConfigProfileId::random().0));
    std::fs::write(broken, "not toml at all {{{").expect("write");

    let profiles = ProfileSet::load(dir.path(), None, None);

    assert_eq!(
        profiles.ssh_profile(Some(good.id)).map(|p| p.id),
        Ok(good.id)
    );
    assert_eq!(
        profiles.ssh_profile(None).map(|p| p.id),
        Ok(AlgorithmProfile::modern().id),
        "a connection without a choice gets no default here"
    );
    assert!(profiles.ssh_library.get(good.id).is_some());
    assert_eq!(
        profiles.ssh_library.profiles().len(),
        AlgorithmProfile::builtins().len() + 1,
        "the built-ins and the one readable profile"
    );
}

#[test]
fn the_built_in_profiles_apply_without_a_data_dir() {
    let profiles = ProfileSet::default();
    let modern = profiles.ssh_profile(None).expect("modern");
    assert!(!modern.legacy_report().needs_warning());
    assert!(
        profiles
            .ssh_profile(Some(SshConfigProfileId::random()))
            .is_err(),
        "an unknown profile fails instead of falling back"
    );
}

fn connector(kerberos: bool, profiles: AlgorithmPolicy) -> SystemConnector {
    SystemConnector {
        env: ConnectEnv {
            data_dir: None,
            verifier: Arc::new(PinnedHostKeys::new([])),
            prompter: Arc::new(PromptHub::new().0),
            auth: factory(AuthSources {
                kerberos,
                ..AuthSources::prompts_only()
            }),
            serial_ports: SerialPorts::System,
            local_shells: LocalShells::System,
            chain_probe: ResourceProbe::new(),
            rules: AlgorithmRules {
                profiles,
                ..AlgorithmRules::default()
            }
            .into(),
            knock_forbidden: Shared::default(),
            x11_prompt_timeout: transitus_ssh::x11::TRUSTED_PROMPT_TIMEOUT,
            tunnel_warnings: Default::default(),
        },
    }
}

fn saved_hop(options: SshSessionOptions) -> SshHop {
    saved_hop_as(options, None)
}

fn saved_hop_as(options: SshSessionOptions, username: Option<&str>) -> SshHop {
    let session = Session {
        accent: None,
        id: SessionId::random(),
        name: "bastion".into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: "bastion.lan".into(),
            username: username.map(str::to_owned),
            options,
            ..SshSessionConfig::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    SshHop::from_session(&session).expect("an SSH session is a jump host")
}

/// The limit of one attempt the tests' SSH connections share.
const HOP_ATTEMPT: Duration = Duration::from_secs(7);

/// What the chain's environment hands the connector for `hop`.
async fn hop_setup(
    connector: &SystemConnector,
    hop: &SshHop,
) -> Result<SshHopSetup, HopSetupError> {
    let env = AppChainEnv(connector.shared(
        "alice",
        connector.profiles(None, ProfileProtocol::Ssh),
        None,
        HOP_ATTEMPT,
    ));
    env.ssh_hop(hop).await
}

#[tokio::test]
async fn a_jump_hop_logs_in_with_its_saved_name_else_the_shared_one() {
    let open = connector(false, AlgorithmPolicy::default());
    let named = saved_hop_as(SshSessionOptions::default(), Some(" ops "));
    let blank = saved_hop_as(SshSessionOptions::default(), Some("  "));
    let unnamed = saved_hop(SshSessionOptions::default());

    for (hop, expected) in [(&named, "ops"), (&blank, "alice"), (&unnamed, "alice")] {
        let setup = hop_setup(&open, hop)
            .await
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(setup.config.username, expected);
        assert_eq!(
            setup.config.connect_timeout, HOP_ATTEMPT,
            "a hop connects within the limit of one attempt"
        );
    }
}

#[tokio::test]
async fn a_jump_hop_without_a_name_logs_in_as_its_credentials_vault_username() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, _) = vault_with(dir.path(), Vec::new());
    let entry = transitus_vault::VaultEntry::new(stored_password("pw"))
        .with_username("ops")
        .expect("username");
    vault.lock().expect("vault").put_entry(&entry).expect("put");
    let mut connector = connector(false, AlgorithmPolicy::default());
    connector.env.auth.vault = VaultSlot::filled(vault);

    let mut credentialed = saved_hop(SshSessionOptions::default());
    credentialed.credential = Some(entry.id);
    let mut named = saved_hop_as(SshSessionOptions::default(), Some("root"));
    named.credential = Some(entry.id);

    for (hop, expected) in [(&credentialed, "ops"), (&named, "root")] {
        let setup = hop_setup(&connector, hop)
            .await
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(setup.config.username, expected);
    }
}

#[tokio::test]
async fn a_jump_hop_never_forwards_the_agent_or_x11() {
    let hop = saved_hop(SshSessionOptions {
        agent_forwarding: Some(true),
        x11: Some(X11Settings {
            mode: X11Mode::Untrusted,
            ..X11Settings::default()
        }),
        ..SshSessionOptions::default()
    });

    let setup = hop_setup(&connector(false, AlgorithmPolicy::default()), &hop)
        .await
        .unwrap_or_else(|err| panic!("{err}"));

    assert!(!setup.config.agent_forwarding);
    assert!(setup.config.forwarding_agent.is_none());
    assert!(setup.config.inbound_channels.is_none());
}

#[tokio::test]
async fn a_file_sessions_dialer_never_forwards_the_agent_x11_or_ports() {
    let target = SshTarget {
        options: SshOptionSettings {
            agent_forwarding: true,
            x11: X11Settings {
                mode: X11Mode::Untrusted,
                ..X11Settings::default()
            },
            forwards: vec![transitus_core::model::PortForwardSpec::Dynamic {
                bind_addr: "127.0.0.1".into(),
                bind_port: 1080,
                allow_non_loopback_bind: false,
                socks_auth_required: false,
                credential: None,
            }],
            ..SshOptionSettings::default()
        },
        ..direct_target(false)
    };

    let dialer = connector(false, AlgorithmPolicy::default())
        .ssh_dialer(&target, None, ProfileProtocol::Ssh, None)
        .unwrap_or_else(|err| panic!("{err}"));

    assert!(!dialer.config.agent_forwarding);
    assert!(dialer.config.forwarding_agent.is_none());
    assert!(dialer.config.inbound_channels.is_none());
}

#[tokio::test]
async fn a_jump_hops_own_algorithm_set_is_validated_and_subject_to_the_admin_policy() {
    let mut only_ctr = custom(&AlgorithmProfile::modern());
    only_ctr.ciphers = vec!["aes256-ctr".into()];
    let hop = |set: InlineAlgorithms| {
        saved_hop(SshSessionOptions {
            algorithm_override: Some(set),
            ..SshSessionOptions::default()
        })
    };
    let open = connector(false, AlgorithmPolicy::default());

    let setup = hop_setup(&open, &hop(only_ctr))
        .await
        .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(setup.config.algorithms.cipher.len(), 1, "the hop's own set");

    let forbid_legacy = connector(
        false,
        AlgorithmPolicy {
            forbid_legacy: true,
            allowed_profiles: None,
        },
    );
    let legacy = hop(custom(&AlgorithmProfile::legacy_network_gear()));
    let Err(refused) = hop_setup(&forbid_legacy, &legacy).await else {
        panic!("a legacy set on a hop must be refused under forbid_legacy");
    };
    assert!(
        refused.0.contains("forbids legacy SSH algorithms"),
        "{refused}"
    );

    let only_modern = connector(
        false,
        AlgorithmPolicy {
            forbid_legacy: false,
            allowed_profiles: Some(vec![transitus_ssh::profile::MODERN_PROFILE_ID]),
        },
    );
    let modern = hop(custom(&AlgorithmProfile::modern()));
    let Err(refused) = hop_setup(&only_modern, &modern).await else {
        panic!("a custom set on a hop is not a listed profile");
    };
    assert!(
        refused.0.contains("does not allow SSH algorithm profile"),
        "{refused}"
    );
}

#[tokio::test]
async fn a_chain_connector_source_built_earlier_reads_the_rules_set_later() {
    let open = connector(false, AlgorithmPolicy::default());
    // What the chain source of the registry holds: a clone of the environment.
    let earlier = SystemConnector {
        env: open.env.clone(),
    };
    let legacy = saved_hop(SshSessionOptions {
        algorithm_override: Some(custom(&AlgorithmProfile::legacy_network_gear())),
        ..SshSessionOptions::default()
    });
    assert!(hop_setup(&earlier, &legacy).await.is_ok(), "allowed first");

    assert!(open.env.rules.set(AlgorithmRules {
        profiles: AlgorithmPolicy {
            forbid_legacy: true,
            allowed_profiles: None,
        },
        ..AlgorithmRules::default()
    }));

    let Err(refused) = hop_setup(&earlier, &legacy).await else {
        panic!("the earlier source must see the new rule");
    };
    assert!(
        refused.0.contains("forbids legacy SSH algorithms"),
        "{refused}"
    );
}

#[test]
fn a_registry_built_before_the_pkcs11_module_changed_reads_the_new_one() {
    let first = factory(AuthSources::prompts_only());
    let clone = first.clone();
    assert!(clone.pkcs11_module.get().is_none());
    assert!(first.pkcs11_module.set(Some(PathBuf::from("card.so"))));
    assert_eq!(clone.pkcs11_module.get(), Some(PathBuf::from("card.so")));
    assert!(
        !first.pkcs11_module.set(Some(PathBuf::from("card.so"))),
        "the same value is not a change"
    );
}

fn direct_target(delegate_credentials: bool) -> SshTarget {
    SshTarget {
        host: "127.0.0.1".into(),
        port: 1,
        username: Some("alice".into()),
        auth_method: SshAuthMethod::Password,
        credential: None,
        algorithm_profile: None,
        transfer_mode: TransferMode::default(),
        transfer_limit: Default::default(),
        chain: None,
        denied: Vec::new(),
        options: SshOptionSettings {
            delegate_credentials,
            ..SshOptionSettings::default()
        },
        forward_policy: ForwardPolicy::LOOPBACK_ONLY,
        inherited_login: None,
        hop_logins: Vec::new(),
        connect: transitus_core::model::ConnectAttemptsSettings::SSH,
    }
}

// Kerberos is tried only for a session with a credential; without one the user is asked first.
#[tokio::test]
async fn the_destinations_delegation_flag_reaches_the_registry() {
    let connector = connector(true, AlgorithmPolicy::default());
    DelegationLog::take();
    for delegate in [true, false] {
        let target = SshTarget {
            credential: Some(CredentialRef::random()),
            ..direct_target(delegate)
        };
        let _launch = connector
            .launch_ssh(TabId::test(1), &target, None, 80, 24, None)
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(DelegationLog::take(), [delegate]);
    }
    let _launch = connector
        .launch_ssh(TabId::test(1), &direct_target(true), None, 80, 24, None)
        .unwrap_or_else(|err| panic!("{err}"));
    assert!(
        DelegationLog::take().is_empty(),
        "no credential, no Kerberos"
    );
}

// Delegation is destination-only: a hop never gets the ticket, whatever its own session says.
#[tokio::test]
async fn a_jump_hop_never_delegates_even_when_its_saved_session_opts_in() {
    let connector = connector(true, AlgorithmPolicy::default());
    DelegationLog::take();
    for delegate in [true, false] {
        let mut hop = saved_hop(SshSessionOptions {
            delegate_credentials: Some(delegate),
            ..SshSessionOptions::default()
        });
        hop.credential = Some(CredentialRef::random());
        hop_setup(&connector, &hop)
            .await
            .unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(DelegationLog::take(), [false]);
    }
    let mut ad_hoc = SshHop::ad_hoc("bastion.lan", 22);
    ad_hoc.credential = Some(CredentialRef::random());
    hop_setup(&connector, &ad_hoc)
        .await
        .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(
        DelegationLog::take(),
        [false],
        "no saved session, no delegation"
    );
}

#[tokio::test]
async fn a_jump_hop_without_a_credential_asks_how_to_sign_in() {
    let connector = connector(true, AlgorithmPolicy::default());
    DelegationLog::take();
    let setup = hop_setup(&connector, &SshHop::ad_hoc("bastion.lan", 22))
        .await
        .unwrap_or_else(|err| panic!("{err}"));
    assert!(
        DelegationLog::take().is_empty(),
        "no Kerberos before asking"
    );
    assert!(setup.registry.signers().is_empty());
    assert_eq!(
        kinds_of(&setup.registry),
        [
            AuthMethodKind::None,
            AuthMethodKind::PublicKey,
            AuthMethodKind::Password,
            AuthMethodKind::KeyboardInteractive,
        ],
        "the sign-in prompt's slots only"
    );
}

/// A connector over a locked vault whose locked reads ask to be unlocked; the session lock
/// owns the unlock hub and must stay alive.
fn locked_vault_connector(
    dir: &std::path::Path,
) -> (SystemConnector, crate::session_lock::SessionLock) {
    let kek = transitus_vault::MasterPasswordKek::for_tests(transitus_core::logging::Secret::new(
        "pw".to_owned(),
    ))
    .expect("kek");
    let vault = Vault::create(dir, &kek).expect("create vault");
    let mut lock = crate::session_lock::SessionLock::new(Some(vault));
    lock.lock();
    let mut connector = connector(false, AlgorithmPolicy::default());
    connector.env.auth.vault = lock.vault_slot();
    connector.env.auth.unlock = Some(lock.unlock_hub());
    (connector, lock)
}

fn quick_spec() -> ConnectSpec {
    ConnectSpec::quick(
        &crate::panels::session_tree::QuickConnect {
            protocol: crate::panels::session_tree::QuickProtocol::Ssh,
            username: None,
            host: "127.0.0.1".into(),
            port: 22,
            port_typed: true,
        },
        &crate::session::spec::no_profiles(),
        &transitus_core::settings::ProxyMode::System,
    )
    .expect("spec")
}

#[tokio::test]
async fn a_connect_started_by_automation_reads_a_locked_vault_without_asking_to_unlock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (connector, _lock) = locked_vault_connector(dir.path());

    assert!(
        connector.without_unlock_prompts(&quick_spec()).is_none(),
        "a user's connect keeps the prompt"
    );
    let quiet = connector
        .without_unlock_prompts(&quick_spec().unattended())
        .expect("automation drops the prompt");
    assert!(quiet.env.auth.unlock.is_none());
    assert!(quiet.env.auth.vault.is_filled(), "the vault is still read");

    // With the prompt in place this read would wait for a dialog nobody answers.
    let credentials = quiet.env.auth.credentials(None).expect("vault credentials");
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        credentials.resolve(CredentialRef::random()),
    )
    .await
    .expect("the read did not wait for an unlock");
    assert!(matches!(read, Err(CredentialError::Locked)));
}

/// An unlocked vault in `dir` holding `kinds`, and the ids of the entries in that order.
fn vault_with(dir: &Path, kinds: Vec<EntryKind>) -> (Arc<Mutex<Vault>>, Vec<CredentialRef>) {
    let kek = transitus_vault::MasterPasswordKek::for_tests(transitus_core::logging::Secret::new(
        "pw".to_owned(),
    ))
    .expect("kek");
    let mut vault = Vault::create(dir, &kek).expect("create vault");
    let ids = kinds
        .into_iter()
        .map(|kind| {
            let entry = transitus_vault::VaultEntry::new(kind);
            vault.put_entry(&entry).expect("put entry");
            entry.id
        })
        .collect();
    (Arc::new(Mutex::new(vault)), ids)
}

fn stored_key(key: &transitus_ssh::russh::keys::PrivateKey) -> EntryKind {
    let text = key
        .to_openssh(transitus_ssh::russh::keys::ssh_key::LineEnding::LF)
        .expect("encode key");
    EntryKind::SshKey {
        private_key: transitus_core::logging::Secret::new(text.as_bytes().to_vec()),
        passphrase: None,
    }
}

fn stored_password(password: &str) -> EntryKind {
    EntryKind::Password(transitus_core::logging::Secret::new(password.to_owned()))
}

fn random_key() -> transitus_ssh::russh::keys::PrivateKey {
    transitus_ssh::russh::keys::PrivateKey::random(
        &mut rand::rng(),
        transitus_ssh::russh::keys::ssh_key::Algorithm::Ed25519,
    )
    .expect("generate key")
}

async fn decided_kinds(registry: &AuthRegistry) -> Vec<AuthMethodKind> {
    registry
        .decided_plan()
        .await
        .iter()
        .map(|method| method.kind())
        .collect()
}

fn kinds_of(registry: &AuthRegistry) -> Vec<AuthMethodKind> {
    registry.plan().iter().map(|method| method.kind()).collect()
}

#[tokio::test]
async fn a_key_credential_puts_publickey_first_whatever_the_session_says() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file_ref = EntryKind::KeyFileRef(dir.path().join("id_ed25519"));
    let (vault, ids) = vault_with(dir.path(), vec![stored_key(&random_key()), file_ref]);
    let mut factory = factory(AuthSources::prompts_only());
    factory.vault = VaultSlot::filled(vault);
    for credential in ids {
        for method in [
            SshAuthMethod::Password,
            SshAuthMethod::KeyboardInteractive,
            SshAuthMethod::Agent,
        ] {
            let registry = factory.registry(&method, Some(credential), false, None);
            assert_eq!(
                decided_kinds(&registry).await[..2],
                [AuthMethodKind::None, AuthMethodKind::PublicKey],
                "{method:?}"
            );
            assert_eq!(
                registry.signers().len(),
                1,
                "the vault key signer is the only signer without agent or key files"
            );
        }
    }
}

#[tokio::test]
async fn a_password_credential_reaches_the_stored_password_first() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, ids) = vault_with(dir.path(), vec![stored_password("pw")]);
    let mut factory = factory(AuthSources::prompts_only());
    factory.vault = VaultSlot::filled(vault);

    let registry = factory.registry(&SshAuthMethod::PublicKey, Some(ids[0]), false, None);
    assert_eq!(
        decided_kinds(&registry).await,
        [
            AuthMethodKind::None,
            // The stored password, then the prompt.
            AuthMethodKind::Password,
            AuthMethodKind::Password,
            // The stored password answering the server's question, then the prompt.
            AuthMethodKind::KeyboardInteractive,
            AuthMethodKind::KeyboardInteractive,
            AuthMethodKind::PublicKey,
        ]
    );
}

#[tokio::test]
async fn a_vault_created_after_the_connector_was_built_supplies_the_stored_password() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lock = crate::session_lock::SessionLock::new(None);
    let mut connector = connector(false, AlgorithmPolicy::default());
    connector.env.auth.vault = lock.vault_slot();
    connector.env.auth.unlock = Some(lock.unlock_hub());
    let built = connector.env.auth.clone();
    assert!(
        built.credentials(None).is_none(),
        "no vault: nothing to read and no unlock to ask for"
    );

    let (vault, ids) = vault_with(dir.path(), vec![stored_password("pw")]);
    assert!(connector.env.auth.vault.fill(vault));

    let credentials = built.credentials(None).expect("the new vault");
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        credentials.resolve(ids[0]),
    )
    .await
    .expect("the unlocked vault is read without an unlock");
    let Ok(EntryKind::Password(password)) = read else {
        panic!("the stored password");
    };
    assert_eq!(password.expose_secret(), "pw");
    let registry = built.registry(&SshAuthMethod::PublicKey, Some(ids[0]), false, None);
    assert_eq!(
        decided_kinds(&registry).await[..2],
        [AuthMethodKind::None, AuthMethodKind::Password],
        "the credential decides the method"
    );
}

#[tokio::test]
async fn a_credential_that_cannot_be_read_leaves_the_sessions_method_first() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, _) = vault_with(dir.path(), Vec::new());
    let mut factory = factory(AuthSources::prompts_only());
    factory.vault = VaultSlot::filled(vault);

    let deleted = CredentialRef::random();
    let registry = factory.registry(
        &SshAuthMethod::KeyboardInteractive,
        Some(deleted),
        false,
        None,
    );
    let decided = decided_kinds(&registry).await;
    assert_eq!(decided, kinds_of(&registry));
    assert_eq!(
        decided[..2],
        [AuthMethodKind::None, AuthMethodKind::KeyboardInteractive]
    );
}

#[tokio::test]
async fn without_a_credential_the_sign_in_prompt_takes_every_slot_and_the_method_orders_them() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, _) = vault_with(dir.path(), Vec::new());
    let mut factory = factory(AuthSources::prompts_only());
    factory.vault = VaultSlot::filled(vault);

    let expected = [
        (
            SshAuthMethod::Password,
            [
                AuthMethodKind::None,
                AuthMethodKind::Password,
                AuthMethodKind::PublicKey,
                AuthMethodKind::KeyboardInteractive,
            ],
        ),
        (
            SshAuthMethod::KeyboardInteractive,
            [
                AuthMethodKind::None,
                AuthMethodKind::KeyboardInteractive,
                AuthMethodKind::PublicKey,
                AuthMethodKind::Password,
            ],
        ),
        (
            SshAuthMethod::PublicKey,
            [
                AuthMethodKind::None,
                AuthMethodKind::PublicKey,
                AuthMethodKind::Password,
                AuthMethodKind::KeyboardInteractive,
            ],
        ),
    ];
    for (method, kinds) in expected {
        let registry = factory.registry(&method, None, false, None);
        assert_eq!(decided_kinds(&registry).await, kinds, "{method:?}");
        assert_eq!(kinds_of(&registry), kinds, "{method:?}");
        assert!(registry.signers().is_empty(), "{method:?}");
    }
}

/// What each signer offers in registration order; the agent is the machine's, so it is
/// only named.
async fn signer_order(
    registry: &AuthRegistry,
) -> Vec<(String, Vec<transitus_ssh::russh::keys::PublicKey>)> {
    use transitus_ssh::signer::SignerContext;
    let prompter = CountingPrompter::default();
    let context = SignerContext {
        host: "host",
        port: 22,
        username: "user",
        prompter: &prompter,
    };
    let mut order = Vec::new();
    for signer in registry.signers() {
        let keys = match signer.name() {
            "agent" => Vec::new(),
            _ => signer
                .identities(&context)
                .await
                .unwrap_or_else(|err| panic!("{err}"))
                .into_iter()
                .map(|identity| identity.public_key)
                .collect(),
        };
        order.push((signer.name().to_owned(), keys));
    }
    order
}

fn write_default_key(dir: &Path, key: &transitus_ssh::russh::keys::PrivateKey) {
    let text = key
        .to_openssh(transitus_ssh::russh::keys::ssh_key::LineEnding::LF)
        .expect("encode key");
    std::fs::write(dir.join("id_ed25519"), text.as_bytes()).expect("write key file");
}

#[tokio::test]
async fn the_credentials_key_is_offered_before_the_agents_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (credential_key, file_key) = (random_key(), random_key());
    write_default_key(dir.path(), &file_key);
    let (vault, ids) = vault_with(dir.path(), vec![stored_key(&credential_key)]);
    let mut factory = factory(AuthSources {
        agent: true,
        key_dir: Some(dir.path().to_owned()),
        ..AuthSources::prompts_only()
    });
    factory.vault = VaultSlot::filled(vault);

    let registry = factory.registry(&SshAuthMethod::Agent, Some(ids[0]), false, None);
    assert_eq!(
        signer_order(&registry).await,
        [
            ("key".to_owned(), vec![credential_key.public_key().clone()]),
            ("agent".to_owned(), Vec::new()),
            ("key".to_owned(), vec![file_key.public_key().clone()]),
        ]
    );
}

#[tokio::test]
async fn without_a_credential_no_key_is_offered_unless_the_session_names_the_agent() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_default_key(dir.path(), &random_key());
    std::fs::write(dir.path().join("id_ed25519_sk"), b"security key stub").expect("write");
    let (vault, _) = vault_with(dir.path(), Vec::new());
    let mut factory = factory(AuthSources {
        agent: true,
        key_dir: Some(dir.path().to_owned()),
        kerberos: true,
        security_keys: true,
        ..AuthSources::prompts_only()
    });
    factory.vault = VaultSlot::filled(vault);
    DelegationLog::take();

    for method in [
        SshAuthMethod::PublicKey,
        SshAuthMethod::Password,
        SshAuthMethod::KeyboardInteractive,
    ] {
        let registry = factory.registry(&method, None, true, None);
        assert!(registry.signers().is_empty(), "{method:?}");
        assert!(
            !kinds_of(&registry).contains(&AuthMethodKind::GssapiWithMic),
            "{method:?}"
        );
    }
    let agent = factory.registry(&SshAuthMethod::Agent, None, false, None);
    assert_eq!(
        signer_order(&agent).await,
        [("agent".to_owned(), Vec::new())],
        "the agent the session names, and no key file"
    );
    assert!(
        DelegationLog::take().is_empty(),
        "no Kerberos backend was built"
    );
}

/// Answers the sign-in prompt with `answer` and records every prompt kind it saw.
struct SignInPrompter {
    answer: Box<dyn Fn() -> transitus_ssh::prompt::PromptResponse + Send + Sync>,
    seen: Mutex<Vec<transitus_ssh::prompt::PromptKind>>,
}

impl SignInPrompter {
    fn new(
        answer: impl Fn() -> transitus_ssh::prompt::PromptResponse + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            answer: Box::new(answer),
            seen: Mutex::default(),
        })
    }
}

impl AuthPrompter for SignInPrompter {
    fn prompt<'a>(
        &'a self,
        request: &'a transitus_ssh::prompt::PromptRequest,
    ) -> BoxFuture<'a, transitus_ssh::prompt::PromptResponse> {
        self.seen.lock().unwrap().push(request.kind.clone());
        let answer = (self.answer)();
        Box::pin(async move { answer })
    }
}

/// Dials `target` on `server` with a default key file the server accepts in `~/.ssh` and the
/// agent on, answering the sign-in prompt through `prompter`.
async fn dial_credentialless(
    server: &super::super::test_support::SshServer,
    key_dir: &Path,
    prompter: Arc<SignInPrompter>,
) -> Result<transitus_ssh::client::SshClient, String> {
    let mut connector = connector(false, AlgorithmPolicy::default());
    connector.env.verifier = Arc::new(PinnedHostKeys::new([server.host_key.clone()]));
    connector.env.prompter = prompter;
    connector.env.auth.sources = AuthSources {
        key_dir: Some(key_dir.to_owned()),
        ..AuthSources::prompts_only()
    };
    let target = SshTarget {
        port: server.addr.port(),
        ..direct_target(false)
    };
    let dialer = connector
        .ssh_dialer(&target, None, ProfileProtocol::Sftp, None)
        .unwrap_or_else(|err| panic!("{err}"));
    super::super::test_support::bounded(dialer.dial()).await
}

#[tokio::test]
async fn a_session_without_a_credential_asks_before_trying_any_key() {
    let key = random_key();
    let server =
        super::super::test_support::SshServer::start_accepting_key(key.public_key().clone()).await;
    let dir = tempfile::tempdir().expect("tempdir");
    write_default_key(dir.path(), &key);
    let prompter = SignInPrompter::new(|| transitus_ssh::prompt::PromptResponse::Unavailable);

    let refused = dial_credentialless(&server, dir.path(), prompter.clone()).await;

    assert!(refused.is_err(), "the default key file was never tried");
    assert_eq!(auths(&server), 0, "no key reached the server");
    assert_eq!(
        *prompter.seen.lock().unwrap(),
        [transitus_ssh::prompt::PromptKind::SignIn {
            password: false,
            key_file: true
        }]
    );
}

#[tokio::test]
async fn a_key_file_chosen_at_the_sign_in_prompt_signs_in() {
    let key = random_key();
    let server =
        super::super::test_support::SshServer::start_accepting_key(key.public_key().clone()).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let chosen = dir.path().join("work_key");
    std::fs::write(
        &chosen,
        key.to_openssh(transitus_ssh::russh::keys::ssh_key::LineEnding::LF)
            .expect("encode key")
            .as_bytes(),
    )
    .expect("write key file");
    let answer = chosen.clone();
    let prompter = SignInPrompter::new(move || {
        transitus_ssh::prompt::PromptResponse::KeyFile(transitus_ssh::prompt::KeyFileAnswer {
            path: answer.clone(),
            passphrase: None,
        })
    });

    let client = dial_credentialless(&server, dir.path(), prompter.clone())
        .await
        .unwrap_or_else(|err| panic!("{err}"));

    let success = client.authenticated().cloned().expect("authenticated");
    assert_eq!(success.method, AuthMethodKind::PublicKey);
    assert_eq!(auths(&server), 1, "the chosen key, once");
    assert_eq!(prompter.seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_jump_hops_own_credential_decides_the_hops_method() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, ids) = vault_with(dir.path(), vec![stored_key(&random_key())]);
    let mut connector = connector(false, AlgorithmPolicy::default());
    connector.env.auth.vault = VaultSlot::filled(vault);
    let mut hop = saved_hop(SshSessionOptions::default());
    assert_eq!(
        hop.ssh_config()
            .map(|ssh| ssh.connection_settings().auth_method),
        Some(SshAuthMethod::Password)
    );
    hop.credential = Some(ids[0]);

    let setup = hop_setup(&connector, &hop)
        .await
        .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(
        decided_kinds(&setup.registry).await[..2],
        [AuthMethodKind::None, AuthMethodKind::PublicKey]
    );
}

/// Answers nothing and counts the questions.
#[derive(Default)]
struct CountingPrompter(std::sync::atomic::AtomicUsize);

impl AuthPrompter for CountingPrompter {
    fn prompt<'a>(
        &'a self,
        _request: &'a transitus_ssh::prompt::PromptRequest,
    ) -> BoxFuture<'a, transitus_ssh::prompt::PromptResponse> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { transitus_ssh::prompt::PromptResponse::Unavailable })
    }
}

#[tokio::test]
async fn a_typed_one_time_credential_answers_only_the_destinations_sign_in_question() {
    use transitus_ssh::prompt::{PromptKind, PromptRequest, PromptResponse};

    use crate::session::prompt::EnteredCredential;

    let request = |kind: PromptKind, host: &str| PromptRequest {
        kind,
        host: host.into(),
        username: "root".into(),
        name: "Sign in".into(),
        instructions: String::new(),
        fields: Vec::new(),
        attempt: 1,
    };
    let sign_in = PromptKind::SignIn {
        password: true,
        key_file: true,
    };
    let inner = Arc::new(CountingPrompter::default());
    let typed = EnteredCredential::Password {
        username: "root".into(),
        password: zeroize::Zeroizing::new("typed".into()),
    };
    let prompter = super::auth::EnteredSignIn::wrap(inner.clone(), "core.lan", Some(&typed));

    match prompter.prompt(&request(sign_in.clone(), "core.lan")).await {
        PromptResponse::Answers(answers) => {
            assert_eq!(answers.len(), 1);
            assert_eq!(answers[0].expose_secret(), "typed");
        }
        other => panic!("the typed password answers, got {other:?}"),
    }
    assert_eq!(inner.0.load(Ordering::SeqCst), 0);
    let _ = prompter.prompt(&request(sign_in.clone(), "jump.lan")).await;
    let _ = prompter
        .prompt(&request(PromptKind::Password, "core.lan"))
        .await;
    assert_eq!(
        inner.0.load(Ordering::SeqCst),
        2,
        "a jump host's sign-in and the server's own questions are asked as before"
    );

    let key_file = EnteredCredential::KeyFile {
        username: "root".into(),
        path: "id_ed25519".into(),
        passphrase: zeroize::Zeroizing::new(String::new()),
    };
    let prompter = super::auth::EnteredSignIn::wrap(inner.clone(), "core.lan", Some(&key_file));
    match prompter.prompt(&request(sign_in.clone(), "core.lan")).await {
        PromptResponse::KeyFile(answer) => {
            assert_eq!(answer.path, std::path::Path::new("id_ed25519"));
            assert!(answer.passphrase.is_none(), "an empty passphrase is none");
        }
        other => panic!("the typed key file answers, got {other:?}"),
    }
    let saved = EnteredCredential::Saved(transitus_core::model::CredentialRef::random());
    let prompter = super::auth::EnteredSignIn::wrap(inner.clone(), "core.lan", Some(&saved));
    let _ = prompter.prompt(&request(sign_in, "core.lan")).await;
    assert_eq!(
        inner.0.load(Ordering::SeqCst),
        3,
        "a vault credential answers nothing"
    );
}

#[tokio::test]
async fn a_jump_host_with_the_destination_name_is_not_answered() {
    use transitus_ssh::prompt::{PromptKind, PromptRequest, PromptResponse};

    use crate::session::prompt::EnteredCredential;

    let inner = Arc::new(CountingPrompter::default());
    let mut connector = connector(false, AlgorithmPolicy::default());
    connector.env.prompter = inner.clone();
    let target = SshTarget {
        host: "core.lan".into(),
        port: 22,
        ..direct_target(false)
    };
    let typed = EnteredCredential::Password {
        username: "root".into(),
        password: zeroize::Zeroizing::new("typed".into()),
    };
    let shared = connector
        .shared(
            "root",
            connector.profiles(None, ProfileProtocol::Ssh),
            None,
            HOP_ATTEMPT,
        )
        .entering(&target, Some(&typed));
    let sign_in = PromptRequest {
        kind: PromptKind::SignIn {
            password: true,
            key_file: true,
        },
        host: "core.lan".into(),
        username: "root".into(),
        name: "Sign in".into(),
        instructions: String::new(),
        fields: Vec::new(),
        attempt: 1,
    };

    let hop = AppChainEnv(shared.clone())
        .ssh_hop(&SshHop::ad_hoc("core.lan", 2222))
        .await
        .unwrap_or_else(|err| panic!("{err}"));
    let answered = hop.prompter.prompt(&sign_in).await;

    assert!(matches!(answered, PromptResponse::Unavailable));
    assert_eq!(inner.0.load(Ordering::SeqCst), 1);
    let answered = shared.destination_prompter.prompt(&sign_in).await;
    assert!(matches!(answered, PromptResponse::Answers(_)));
    assert_eq!(inner.0.load(Ordering::SeqCst), 1);
}

/// Dials `target` on `server` through a connector over `vault`; the prompter must stay
/// silent.
async fn dial_without_prompts(
    server_key: &transitus_ssh::russh::keys::PublicKey,
    vault: Arc<Mutex<Vault>>,
    target: &SshTarget,
) -> transitus_ssh::auth::AuthSuccess {
    let prompter = Arc::new(CountingPrompter::default());
    let mut connector = connector(false, AlgorithmPolicy::default());
    connector.env.verifier = Arc::new(PinnedHostKeys::new([server_key.clone()]));
    connector.env.prompter = prompter.clone();
    connector.env.auth.vault = VaultSlot::filled(vault);
    let dialer = connector
        .ssh_dialer(target, None, ProfileProtocol::Ssh, None)
        .unwrap_or_else(|err| panic!("{err}"));
    let client = super::super::test_support::bounded(dialer.dial())
        .await
        .unwrap_or_else(|err| panic!("{err}"));
    assert_eq!(prompter.0.load(Ordering::SeqCst), 0, "nothing was asked");
    client.authenticated().cloned().expect("authenticated")
}

#[tokio::test]
async fn a_file_dial_whose_sign_in_fails_is_not_tried_again() {
    let server = super::super::test_support::SshServer::start().await;
    let mut connector = connector(false, AlgorithmPolicy::default());
    connector.env.verifier = Arc::new(PinnedHostKeys::new([server.host_key.clone()]));
    connector.env.prompter = Arc::new(CountingPrompter::default());
    let target = SshTarget {
        port: server.addr.port(),
        ..direct_target(false)
    };
    let dialer = connector
        .ssh_dialer(&target, None, ProfileProtocol::Sftp, None)
        .unwrap_or_else(|err| panic!("{err}"));

    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let Err(err) = super::super::test_support::bounded(
        dialer.dial_reporting(move |attempt| log.lock().unwrap().push(attempt)),
    )
    .await
    else {
        panic!("signed in without a password");
    };

    assert_eq!(seen.lock().unwrap().len(), 1, "{err:?}");
    assert!(!err.text.contains("attempts"), "{err:?}");
}

#[tokio::test]
async fn a_password_session_with_a_key_credential_signs_in_with_the_key() {
    let key = random_key();
    let server =
        super::super::test_support::SshServer::start_accepting_key(key.public_key().clone()).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, ids) = vault_with(dir.path(), vec![stored_key(&key)]);
    let target = SshTarget {
        port: server.addr.port(),
        auth_method: SshAuthMethod::Password,
        credential: Some(ids[0]),
        ..direct_target(false)
    };

    let success = dial_without_prompts(&server.host_key, vault, &target).await;
    assert_eq!(success.method, AuthMethodKind::PublicKey);
}

#[tokio::test]
async fn a_public_key_session_with_a_password_credential_tries_the_password_first() {
    let server = super::super::test_support::SshServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, ids) = vault_with(
        dir.path(),
        vec![stored_password(super::super::test_support::SSH_PASSWORD)],
    );
    let target = SshTarget {
        port: server.addr.port(),
        auth_method: SshAuthMethod::PublicKey,
        credential: Some(ids[0]),
        ..direct_target(false)
    };

    let success = dial_without_prompts(&server.host_key, vault, &target).await;
    let tried: Vec<AuthMethodKind> = success.attempts.iter().map(|a| a.method).collect();
    assert_eq!(tried, [AuthMethodKind::None, AuthMethodKind::Password]);
}

/// A credential inherited from the default profile "Servers", used: the host key is checked
/// first.
fn inherited() -> crate::credential_origin::InheritedUse {
    crate::credential_origin::InheritedCredentialPolicy::decide(
        crate::credential_origin::Transport::Ssh,
        Some(crate::credential_origin::InheritedLogin {
            from: transitus_core::profiles::protocol::FieldSource::DefaultProfile {
                id: transitus_core::model::ProtocolProfileId::random(),
                name: "Servers".into(),
            },
            credential: true,
            user_name: false,
            cleartext_allowed_by: None,
        }),
    )
    .expect("inherited")
}

/// The sign-ins `server` saw so far.
fn auths(server: &super::super::test_support::SshServer) -> usize {
    server
        .log()
        .iter()
        .filter(|entry| entry.starts_with("auth:"))
        .count()
}

/// Dials `target` on `server` through a connector whose host key questions go to a hub;
/// answers the one question with `answer` and returns its sign-in line and whether the dial
/// signed in.
async fn dial_answering(
    server: &super::super::test_support::SshServer,
    vault: Arc<Mutex<Vault>>,
    target: &SshTarget,
    answer: transitus_ssh::hostkey::HostKeyPromptResponse,
) -> (Option<String>, bool) {
    let known = tempfile::tempdir().expect("known hosts");
    let store = Arc::new(transitus_ssh::known_hosts::KnownHostsStore::new(
        transitus_ssh::known_hosts::KnownHostsStore::default_path(known.path()),
    ));
    let (hub, mut rx) = PromptHub::new();
    let mut connector = connector(false, AlgorithmPolicy::default());
    connector.env.verifier = Arc::new(transitus_ssh::hostkey::KnownHostsVerifier::new(
        store,
        Arc::new(hub.clone()),
    ));
    connector.env.prompter = Arc::new(hub);
    connector.env.auth.vault = VaultSlot::filled(vault);
    let dialer = connector
        .ssh_dialer(target, None, ProfileProtocol::Ssh, None)
        .unwrap_or_else(|err| panic!("{err}"));
    let signed_in_before = auths(server);
    let dialing = tokio::spawn(dialer.dial());
    let event = super::super::test_support::bounded(rx.recv())
        .await
        .expect("a host key question");
    let super::super::prompt::HubEvent::HostKey { sign_in, reply, .. } = event else {
        panic!("not a host key question: {event:?}");
    };
    assert_eq!(
        auths(server),
        signed_in_before,
        "nothing is sent while the question is open"
    );
    reply.send(answer);
    let dialed = super::super::test_support::bounded(dialing)
        .await
        .expect("dial task");
    (sign_in, dialed.is_ok())
}

/// The sign-in line of the host key question about `host` that the verifier of `target` asks.
async fn sign_in_of_question_about(target: &SshTarget, host: &str, port: u16) -> Option<String> {
    use transitus_ssh::hostkey::{HostKeyPromptResponse, KnownHostsVerifier};
    use transitus_ssh::russh::keys::PrivateKey;
    use transitus_ssh::russh::keys::ssh_key::Algorithm;
    use transitus_ssh::verifier::HostKeyContext;

    let known = tempfile::tempdir().expect("known hosts");
    let store = Arc::new(transitus_ssh::known_hosts::KnownHostsStore::new(
        transitus_ssh::known_hosts::KnownHostsStore::default_path(known.path()),
    ));
    let (hub, mut rx) = PromptHub::new();
    let mut connector = connector(false, AlgorithmPolicy::default());
    connector.env.verifier = Arc::new(KnownHostsVerifier::new(store, Arc::new(hub)));
    let verifier = connector
        .shared("alice", ProfileSet::default(), None, HOP_ATTEMPT)
        .noting(target)
        .verifier;
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
    let key = transitus_ssh::russh::keys::PublicKeyOrCertificate::from(key.public_key().clone());
    let context = HostKeyContext {
        host: host.to_owned(),
        port,
    };
    // Like russh, poll the check on a task the caller's task-locals do not reach.
    let verifying = tokio::spawn(async move { verifier.verify_noted(&context, &key).await.0 });
    let event = super::super::test_support::bounded(rx.recv())
        .await
        .expect("a host key question");
    let super::super::prompt::HubEvent::HostKey { sign_in, reply, .. } = event else {
        panic!("not a host key question: {event:?}");
    };
    reply.send(HostKeyPromptResponse::Reject);
    super::super::test_support::bounded(verifying)
        .await
        .expect("verify");
    sign_in
}

#[tokio::test]
async fn a_jump_hosts_question_names_the_login_it_inherits_and_the_others_name_none() {
    let target = SshTarget {
        host: "dest.lan".into(),
        port: 22,
        inherited_login: None,
        hop_logins: vec![crate::session::spec::HopLogin {
            host: "jump.lan".into(),
            port: 2222,
            login: inherited(),
        }],
        ..direct_target(false)
    };

    let hop = sign_in_of_question_about(&target, "jump.lan", 2222).await;
    assert!(
        hop.as_deref().is_some_and(|note| note.contains("Servers")),
        "{hop:?}"
    );
    assert_eq!(
        sign_in_of_question_about(&target, "dest.lan", 22).await,
        None,
        "the destination inherits nothing"
    );
    assert_eq!(
        sign_in_of_question_about(&target, "other.lan", 2222).await,
        None
    );
}

#[tokio::test]
async fn an_inherited_credential_waits_for_the_host_key_and_the_question_names_it() {
    use transitus_ssh::hostkey::HostKeyPromptResponse;

    let server = super::super::test_support::SshServer::start().await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, ids) = vault_with(
        dir.path(),
        vec![stored_password(super::super::test_support::SSH_PASSWORD)],
    );
    let target = SshTarget {
        port: server.addr.port(),
        credential: Some(ids[0]),
        inherited_login: Some(inherited()),
        ..direct_target(false)
    };
    let note = crate::strings::inherited_sign_in_note(true, "Default (Servers)");

    let (sign_in, signed_in) = dial_answering(
        &server,
        vault.clone(),
        &target,
        HostKeyPromptResponse::Reject,
    )
    .await;
    assert_eq!(sign_in.as_deref(), Some(note.as_str()));
    assert!(!signed_in);
    assert_eq!(
        auths(&server),
        0,
        "a rejected host key sends no user name, password or signature"
    );

    let (_, signed_in) = dial_answering(
        &server,
        vault.clone(),
        &target,
        HostKeyPromptResponse::AcceptOnce,
    )
    .await;
    assert!(signed_in, "accepting changes nothing about the sign-in");
    assert!(server.log().contains(&"auth:alice".to_owned()));

    let session_set = SshTarget {
        inherited_login: None,
        ..target
    };
    let (sign_in, _) =
        dial_answering(&server, vault, &session_set, HostKeyPromptResponse::Reject).await;
    assert_eq!(sign_in, None, "a session-set credential is not named");
}

type RequestLog = Arc<Mutex<Vec<String>>>;

/// A TCP echo server and an HTTP CONNECT proxy that wants `Proxy-Authorization: <expected>`;
/// both listeners live as long as the value, and the proxy logs each CONNECT.
struct ProxyFixture {
    proxy_port: u16,
    echo_port: u16,
    requests: RequestLog,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ProxyFixture {
    async fn start(expected: &'static str) -> Self {
        use tokio::net::TcpListener;

        let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let proxy = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let (echo_port, proxy_port) = (
            echo.local_addr().expect("echo address").port(),
            proxy.local_addr().expect("proxy address").port(),
        );
        let requests = RequestLog::default();
        let log = requests.clone();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = echo.accept().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = socket.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
        let proxy_task = tokio::spawn(async move {
            while let Ok((socket, _)) = proxy.accept().await {
                tokio::spawn(Self::serve(socket, expected, log.clone()));
            }
        });
        Self {
            proxy_port,
            echo_port,
            requests,
            tasks: vec![echo_task, proxy_task],
        }
    }

    async fn serve(mut client: tokio::net::TcpStream, expected: &str, log: RequestLog) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() > 8192 || !matches!(client.read(&mut byte).await, Ok(1)) {
                return;
            }
            head.push(byte[0]);
        }
        let text = String::from_utf8_lossy(&head).into_owned();
        let target = text
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("CONNECT "))
            .and_then(|line| line.strip_suffix(" HTTP/1.1"))
            .unwrap_or_default()
            .to_owned();
        let auth = text
            .lines()
            .find_map(|line| line.strip_prefix("Proxy-Authorization: "));
        let allowed = auth == Some(expected);
        log.lock()
            .unwrap()
            .push(format!("CONNECT {target} allowed={allowed}"));
        if !allowed {
            let _ = client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                          Proxy-Authenticate: Basic realm=\"fixture\"\r\n\
                          Content-Length: 0\r\n\r\n",
                )
                .await;
            let _ = client.read(&mut byte).await;
            return;
        }
        let Ok(mut upstream) = tokio::net::TcpStream::connect(target.as_str()).await else {
            return;
        };
        if client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .is_ok()
        {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    fn hop(&self) -> ProxyHop {
        ProxyHop::new(ProxyProtocol::HttpConnect, "127.0.0.1", self.proxy_port)
    }

    fn chain(&self, hop: ProxyHop) -> ProxyChain {
        ProxyChain::new(vec![JumpHop::Proxy(hop)], "127.0.0.1", self.echo_port).expect("chain")
    }
}

impl Drop for ProxyFixture {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// `bob:s3cret` as the Basic credentials the fixture proxy expects.
const BOB_BASIC: &str = "Basic Ym9iOnMzY3JldA==";

fn proxy_env(vault: Option<Arc<Mutex<Vault>>>) -> AppChainEnv {
    let mut connector = connector(false, AlgorithmPolicy::default());
    connector.env.auth.vault = vault.into();
    AppChainEnv(connector.shared(
        "alice",
        connector.profiles(None, ProfileProtocol::Ssh),
        None,
        HOP_ATTEMPT,
    ))
}

#[tokio::test]
async fn a_proxy_hop_with_a_vault_credential_connects_through_the_authenticating_proxy() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let fixture = ProxyFixture::start(BOB_BASIC).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, ids) = vault_with(dir.path(), vec![stored_password("s3cret")]);
    let env = proxy_env(Some(vault));
    let hop = fixture.hop().with_credential("bob", ids[0]);

    let credentials = env
        .proxy_credentials(&hop)
        .await
        .expect("credentials")
        .expect("the hop has a credential");
    assert_eq!(credentials.username(), "bob");

    let connector = ChainConnector::new(Arc::new(env));
    let mut tunnel = super::super::test_support::bounded(connector.open(&fixture.chain(hop)))
        .await
        .unwrap_or_else(|err| panic!("{err}"));
    tunnel.write_all(b"ping").await.expect("write");
    let mut echoed = [0u8; 4];
    super::super::test_support::bounded(tunnel.read_exact(&mut echoed))
        .await
        .expect("read");
    assert_eq!(&echoed, b"ping");
    assert_eq!(
        fixture.requests(),
        [format!(
            "CONNECT 127.0.0.1:{} allowed=true",
            fixture.echo_port
        )]
    );
}

#[tokio::test]
async fn a_proxy_credential_that_is_a_key_is_refused_as_the_wrong_kind() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, ids) = vault_with(dir.path(), vec![stored_key(&random_key())]);
    let hop =
        ProxyHop::new(ProxyProtocol::HttpConnect, "127.0.0.1", 3128).with_credential("bob", ids[0]);

    let err = proxy_env(Some(vault))
        .proxy_credentials(&hop)
        .await
        .expect_err("a key is not a proxy password");
    assert!(matches!(err, CredentialError::WrongKind { .. }), "{err}");
}

#[tokio::test]
async fn a_proxy_credential_without_a_user_name_fails_before_any_request() {
    let fixture = ProxyFixture::start(BOB_BASIC).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, ids) = vault_with(dir.path(), vec![stored_password("s3cret")]);
    let env = proxy_env(Some(vault));
    let mut hop = fixture.hop();
    hop.credential = Some(ids[0]);

    let err = env
        .proxy_credentials(&hop)
        .await
        .expect_err("no user name to authenticate as");
    assert!(err.to_string().contains("user name"), "{err}");

    let connector = ChainConnector::new(Arc::new(env));
    super::super::test_support::bounded(connector.open(&fixture.chain(hop)))
        .await
        .expect_err("the hop cannot authenticate");
    assert!(fixture.requests().is_empty(), "nothing was sent");
}

#[tokio::test]
async fn a_proxy_credential_without_a_vault_fails_with_a_clear_error() {
    let hop = ProxyHop::new(ProxyProtocol::HttpConnect, "127.0.0.1", 3128)
        .with_credential("bob", CredentialRef::random());

    let err = proxy_env(None)
        .proxy_credentials(&hop)
        .await
        .expect_err("no vault");
    assert!(err.to_string().contains("no credential vault"), "{err}");
}

#[tokio::test]
async fn a_proxy_credential_of_an_unopened_vault_says_it_could_not_be_opened() {
    let hop = ProxyHop::new(ProxyProtocol::HttpConnect, "127.0.0.1", 3128)
        .with_credential("bob", CredentialRef::random());
    let env = proxy_env(None);
    env.0.auth.vault.mark_unopened();

    let err = env.proxy_credentials(&hop).await.expect_err("unopened");

    assert!(err.to_string().contains("could not be opened"), "{err}");
}

#[tokio::test]
async fn a_proxy_hop_without_a_credential_resolves_to_none() {
    let hop = ProxyHop::new(ProxyProtocol::Socks4, "127.0.0.1", 1080);
    assert!(
        proxy_env(None)
            .proxy_credentials(&hop)
            .await
            .expect("no credential is not an error")
            .is_none()
    );
}
fn shared_under(rules: AlgorithmRules) -> SshShared {
    let connector = connector(false, AlgorithmPolicy::default());
    connector.shared(
        "alice",
        ProfileSet {
            rules,
            ..ProfileSet::default()
        },
        None,
        HOP_ATTEMPT,
    )
}

fn config_error(
    rules: AlgorithmRules,
    profile: Option<SshConfigProfileId>,
    custom: Option<&InlineAlgorithms>,
    knock: &KnockSequence,
) -> ConfigError {
    shared_under(rules)
        .config("host.lan", 22, profile, custom, knock)
        .expect_err("the configuration is refused")
}

fn only_allowing_modern() -> AlgorithmRules {
    AlgorithmRules {
        profiles: AlgorithmPolicy {
            forbid_legacy: false,
            allowed_profiles: Some(vec![transitus_ssh::profile::MODERN_PROFILE_ID]),
        },
        ..AlgorithmRules::default()
    }
}

#[test]
fn an_invalid_knock_is_a_config_error_without_a_restriction() {
    let invalid = KnockSequence(vec![transitus_core::model::KnockStep {
        port: 0,
        protocol: transitus_core::model::KnockProtocol::Tcp,
        delay_ms: 0,
    }]);

    let error = config_error(AlgorithmRules::default(), None, None, &invalid);

    assert!(matches!(error, ConfigError::Knock(_)), "{error:?}");
    assert!(error.to_string().starts_with("The port knock is not valid"));
    assert_eq!(error.restriction(), None);
    assert!(matches!(error.into_transport(), TransportError::Connect(_)));
}

#[test]
fn an_unknown_algorithm_profile_is_a_config_error_without_a_restriction() {
    let error = config_error(
        AlgorithmRules::default(),
        Some(SshConfigProfileId::random()),
        None,
        &KnockSequence::default(),
    );

    assert!(
        matches!(error, ConfigError::Select(SelectError::UnknownProfile(_))),
        "{error:?}"
    );
    assert_eq!(error.restriction(), None);
    assert!(matches!(error.into_transport(), TransportError::Connect(_)));
}

#[test]
fn a_profile_the_admin_does_not_allow_is_refused_by_the_admin_policy() {
    let rules = only_allowing_modern();
    let legacy = Some(transitus_ssh::profile::LEGACY_NETWORK_GEAR_PROFILE_ID);

    let error = config_error(rules, legacy, None, &KnockSequence::default());

    assert!(
        matches!(error, ConfigError::Select(SelectError::NotAllowed { .. })),
        "{error:?}"
    );
    let by = Restriction::admin(transitus_proto::restriction::RestrictedSetting::AlgorithmProfiles);
    assert_eq!(error.restriction(), Some(by));
    match error.into_transport() {
        TransportError::Restricted { kind, by: got, .. } => {
            assert_eq!((kind, got), (ErrorKind::Connect, by));
        }
        other => panic!("expected a restricted error, got {other:?}"),
    }
}

#[test]
fn legacy_algorithms_the_admin_forbids_are_refused_by_the_admin_policy() {
    let rules = AlgorithmRules {
        profiles: AlgorithmPolicy {
            forbid_legacy: true,
            allowed_profiles: None,
        },
        ..AlgorithmRules::default()
    };
    let legacy = custom(&AlgorithmProfile::legacy_network_gear());

    let error = config_error(rules, None, Some(&legacy), &KnockSequence::default());

    assert!(
        matches!(
            error,
            ConfigError::Select(SelectError::LegacyForbidden { .. })
        ),
        "{error:?}"
    );
    assert!(error.restriction().is_some());
}

#[test]
fn a_custom_algorithm_set_that_does_not_validate_is_a_config_error_without_a_restriction() {
    let mut broken = custom(&AlgorithmProfile::modern());
    broken.ciphers = vec!["rot13".into()];

    let error = config_error(
        AlgorithmRules::default(),
        None,
        Some(&broken),
        &KnockSequence::default(),
    );

    assert!(matches!(error, ConfigError::Invalid(_)), "{error:?}");
    assert!(error.to_string().contains("rot13"));
    assert_eq!(error.restriction(), None);
}

#[test]
fn a_host_key_policy_that_leaves_no_host_key_is_a_config_error_naming_the_setting() {
    let mut legacy_only = custom(&AlgorithmProfile::modern());
    legacy_only.host_key_algorithms = vec!["ssh-rsa".into()];
    legacy_only.allow_legacy = true;
    let rules = AlgorithmRules::default();
    let by = rules.host_keys.legacy_restriction();

    let error = config_error(rules, None, Some(&legacy_only), &KnockSequence::default());

    assert!(matches!(error, ConfigError::HostKeys { .. }), "{error:?}");
    assert_eq!(error.restriction(), Some(by));
    assert!(matches!(
        error.into_transport(),
        TransportError::Restricted { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_algorithm_profile_fails_the_connection_naming_the_setting() {
    let connector = connector(
        false,
        AlgorithmPolicy {
            forbid_legacy: false,
            allowed_profiles: Some(Vec::new()),
        },
    );
    let spec = quick_spec().with_username("alice");

    let launch = connector
        .launch(TabId::test(1), &spec, 80, 24)
        .expect("a refusing setting is reported by the connection");

    super::super::test_support::wait_until(|| {
        matches!(
            launch.sources.lifecycle.state(),
            TransportState::Failed(ErrorKind::Connect)
        )
    })
    .await;
    let error = launch.errors.take().expect("the error is kept");
    assert_eq!(
        error.restriction,
        Some(Restriction::admin(
            transitus_proto::restriction::RestrictedSetting::AlgorithmProfiles
        ))
    );
}

fn miss_limit_profile(own: Option<u32>) -> KeepaliveProfile {
    KeepaliveProfile {
        id: KeepaliveProfileId::random(),
        name: "probe".into(),
        protocol_keepalive: Some(Duration::from_secs(30)),
        protocol_keepalive_count_max: own,
        tcp_keepalive: None,
        custom: None,
        schema_version: KeepaliveProfile::SCHEMA_VERSION,
    }
}

fn terminal_limit(own: Option<u32>, settings: u32) -> Option<u32> {
    ProfileSet {
        keepalive: Some(miss_limit_profile(own)),
        rules: AlgorithmRules {
            keepalive_miss_limit: settings,
            ..AlgorithmRules::default()
        },
        ..ProfileSet::default()
    }
    .ending_on_misses()
    .keepalive
    .and_then(|profile| profile.protocol_keepalive_count_max)
}

#[test]
fn a_keepalive_profiles_miss_limit_wins_over_the_settings_value() {
    assert_eq!(terminal_limit(Some(5), 3), Some(5), "the profile wins");
    assert_eq!(terminal_limit(Some(0), 3), Some(0), "0 never ends, over 3");
    assert_eq!(
        terminal_limit(None, 3),
        Some(3),
        "no limit follows Settings"
    );
    assert_eq!(terminal_limit(None, 0), Some(0), "Settings 0 never ends");
    assert_eq!(
        AlgorithmRules::default().keepalive_miss_limit,
        3,
        "the limit is 3 until someone sets another"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_telnet_tunnel_records_the_host_key_warning_of_its_jump_host_for_the_tab() {
    use crate::session::connect::ConnectionState;
    use crate::session::test_support::{
        Harness, SSH_PASSWORD, SshServer, TelnetServer, WarningVerifier,
    };

    let bastion = SshServer::start().await;
    let server = TelnetServer::start().await;
    let jump = Session {
        accent: None,
        id: SessionId::random(),
        name: "bastion".into(),
        folder: None,
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: "127.0.0.1".into(),
            port: Some(bastion.addr.port()),
            auth_method: Some(SshAuthMethod::Password),
            ..SshSessionConfig::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    let target = Session {
        id: SessionId::random(),
        protocol: ProtocolConfig::Telnet(transitus_core::model::TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "127.0.0.1".into(),
            port: Some(server.addr.port()),
            terminal_type: None,
            credential: None,
            proxy: Some(transitus_core::model::ProxyRef::Session(jump.id).into()),
            allow_cleartext_credential: None,
        }),
        ..jump.clone()
    };
    let store: std::collections::HashMap<SessionId, Session> =
        [(jump.id, jump.clone()), (target.id, target.clone())].into();
    let spec = ConnectSpec::from_session(
        &target,
        &crate::session::spec::no_profiles(),
        &store,
        &transitus_core::settings::ProxyMode::System,
        false,
    )
    .expect("chain")
    .with_username("alice");
    let (hub, rx) = PromptHub::new();
    let mut connector = connector(false, AlgorithmPolicy::default());
    connector.env.verifier = Arc::new(WarningVerifier);
    connector.env.prompter = Arc::new(hub);
    connector.env.auth = factory(AuthSources::prompts_only());
    let warnings = connector.env.tunnel_warnings.clone();
    let mut h = Harness::new(connector).answering(rx, Some(SSH_PASSWORD));

    let _ = h
        .sessions
        .connect_spec(spec, None, &h.effective, &h.locked, &mut h.windows);
    let tab = h.sessions.tabs().next().expect("a session tab opened");
    h.pump_until(|h| h.sessions.state(tab) == Some(&ConnectionState::Connected))
        .await;

    let expected = crate::session::status_bar::Warning::Ssh(WarningVerifier::warning()).text();
    assert_eq!(warnings.lines(tab), [expected]);
}
