use std::path::Path;

use tempfile::TempDir;

use super::*;
use crate::model::{
    AlgorithmChoice, ColorProfile, ConnectThroughOverrides, ConnectThroughSettings, CredentialRef,
    DataBits, EndpointOverrides, EndpointSettings, FlowControl, FtpSessionConfig, HighlightProfile,
    KeepaliveProfile, KeyMappingProfile, Parity, PortForwardSpec, ProfileChoice, ProfileProtocol,
    ProtocolConfig, ProtocolProfileId, ProxyChoice, ProxyRef, RdpBarPosition, RdpChannelSettings,
    RdpDisplayOverrides, RdpScale, RdpSecurity, RdpSessionConfig, SerialSessionConfig, Session,
    SessionId, SocksVersion, Source, SshAuthMethod, SshConfigProfile, SshConnectionOverrides,
    SshConnectionSettings, SshSessionConfig, StopBits, TelnetSessionConfig, TerminalOverrides,
    TerminalSettings, VncDisplaySettings, VncSessionConfig,
};
use crate::profiles::{
    DefaultChange, DefaultFor, DeleteError, NameProblem, ProfileKind, ProfileStore,
    ProfileValidator, Profiles, Referrer, SaveError,
};
use crate::storage::{StoredEntity, TypedStore};

struct Data {
    dir: TempDir,
    sessions: TypedStore<Session>,
}

impl Data {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        Self {
            sessions: TypedStore::open(dir.path(), 1).expect("open sessions"),
            dir,
        }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn profiles<P: ProfileKind>(&self) -> Profiles<P> {
        Profiles::open(self.root()).expect("open")
    }

    fn save(&self, session: &Session) {
        self.sessions.save(session).expect("save session");
    }

    fn session(&self, session: &Session) -> Session {
        self.sessions.load(session.id).expect("load").into_value()
    }

    fn defaults_file(&self) -> std::path::PathBuf {
        self.root()
            .join("profiles")
            .join("protocol")
            .join("defaults.toml")
    }
}

fn config(protocol: ProfileProtocol) -> ProtocolConfig {
    match protocol {
        ProfileProtocol::Ssh => ProtocolConfig::Ssh(SshSessionConfig::default()),
        ProfileProtocol::Sftp => ProtocolConfig::Sftp(SshSessionConfig::default()),
        ProfileProtocol::Scp => ProtocolConfig::Scp(SshSessionConfig::default()),
        ProfileProtocol::Telnet => ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "h".to_owned(),
            port: Some(23),
            terminal_type: Some("xterm".to_owned()),
            credential: None,
            proxy: None,
            allow_cleartext_credential: None,
        }),
        ProfileProtocol::Serial => ProtocolConfig::Serial(SerialSessionConfig {
            port: "COM1".to_owned(),
            baud_rate: Some(9600),
            data_bits: Some(DataBits::Eight),
            parity: Some(Parity::None),
            stop_bits: Some(StopBits::One),
            flow_control: Some(FlowControl::None),
            credential: None,
        }),
        ProfileProtocol::Rdp => ProtocolConfig::Rdp(RdpSessionConfig {
            host: "h".to_owned(),
            port: Some(3389),
            display: RdpDisplayOverrides::default(),
            credential: None,
            proxy: None,
            security: Some(RdpSecurity::Nla),
            connect_timeout_secs: None,
            connect_attempts: Some(5),
            channels: RdpChannelSettings::default().into(),
            action_bar: None,
            action_bar_position: None,
            gateway: None,
        }),
        ProfileProtocol::Vnc => ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "h".to_owned(),
            port: Some(5900),
            display: VncDisplaySettings::default().into(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
        ProfileProtocol::Ftp => ProtocolConfig::Ftp(FtpSessionConfig::default()),
        ProfileProtocol::LocalShell => ProtocolConfig::LocalShell(Default::default()),
    }
}

fn session(name: &str, protocol: ProfileProtocol, profile: Option<ProtocolProfileId>) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.to_owned(),
        folder: None,
        tags: Vec::new(),
        protocol: config(protocol),
        schema_version: Session::SCHEMA_VERSION,
        terminal: TerminalSettings::default(),
        order: None,
        description: String::new(),
        notes: String::new(),
        protocol_profile: profile,
    }
}

fn add<P: ProfileKind>(profiles: &Profiles<P>, name: &str) -> P {
    let profile = P::blank(name.to_owned());
    profiles.store.save(&profile).expect("save");
    profile
}

/// The whole life of one kind, so a failure names the protocol that broke.
fn lifecycle<P: ProtocolKind + ProtocolProfile>() {
    let protocol = P::PROTOCOL;
    let data = Data::new();
    let mut profiles = data.profiles::<P>();
    let mut profile = P::blank("Lab".to_owned());
    let id = profile.id();

    profiles
        .store
        .save_validated(&profile, &ProtocolProfileValidator)
        .unwrap_or_else(|err| panic!("{protocol:?}: create: {err:?}"));
    let listed = profiles.store.list().expect("list");
    assert!(
        listed
            .iter()
            .any(|e| e.id == id && e.name == "Lab" && !e.builtin),
        "{protocol:?}: listed"
    );
    assert_eq!(profiles.store.load(id).expect("load").name(), "Lab");
    assert!(
        data.root()
            .join("profiles")
            .join("protocol")
            .join(protocol.slug())
            .join(format!("{}.toml", id.0))
            .is_file(),
        "{protocol:?}: the nested kind directory holds the file"
    );

    profile.set_name("Lab 2".to_owned());
    profiles
        .store
        .save_validated(&profile, &ProtocolProfileValidator)
        .expect("rename");
    assert_eq!(profiles.store.load(id).expect("load").name(), "Lab 2");

    let twin = P::blank("lab 2".to_owned());
    assert_eq!(
        profiles
            .store
            .save_validated(&twin, &ProtocolProfileValidator),
        Err(SaveError::Name(NameProblem::Taken)),
        "{protocol:?}: duplicate name"
    );

    profiles.delete(id, None).expect("delete");
    assert!(profiles.store.load(id).is_err(), "{protocol:?}: deleted");
    assert!(
        profiles
            .store
            .list()
            .expect("list")
            .iter()
            .all(|e| e.id != id)
    );
}

#[test]
fn every_kind_creates_lists_loads_renames_and_deletes() {
    lifecycle::<SshProtocolProfile>();
    lifecycle::<SftpProtocolProfile>();
    lifecycle::<ScpProtocolProfile>();
    lifecycle::<TelnetProtocolProfile>();
    lifecycle::<SerialProtocolProfile>();
    lifecycle::<RdpProtocolProfile>();
    lifecycle::<VncProtocolProfile>();
    lifecycle::<FtpProtocolProfile>();
    lifecycle::<LocalShellProtocolProfile>();
}

#[test]
fn the_same_name_is_allowed_across_kinds() {
    let data = Data::new();
    let ssh = data.profiles::<SshProtocolProfile>();
    let telnet = data.profiles::<TelnetProtocolProfile>();

    ssh.store
        .save_validated(
            &SshProtocolProfile::blank("Office".to_owned()),
            &ProtocolProfileValidator,
        )
        .expect("ssh");
    telnet
        .store
        .save_validated(
            &TelnetProtocolProfile::blank("Office".to_owned()),
            &ProtocolProfileValidator,
        )
        .expect("telnet");

    assert_eq!(
        ssh.store.save_validated(
            &SshProtocolProfile::blank("office".to_owned()),
            &ProtocolProfileValidator
        ),
        Err(SaveError::Name(NameProblem::Taken))
    );
}

#[test]
fn kind_directories_follow_the_protocol_slug() {
    for (protocol, dir) in [
        (
            ProfileProtocol::Ssh,
            <SshProtocolProfile as StoredEntity>::KIND_DIR,
        ),
        (
            ProfileProtocol::Sftp,
            <SftpProtocolProfile as StoredEntity>::KIND_DIR,
        ),
        (
            ProfileProtocol::Scp,
            <ScpProtocolProfile as StoredEntity>::KIND_DIR,
        ),
        (
            ProfileProtocol::Telnet,
            <TelnetProtocolProfile as StoredEntity>::KIND_DIR,
        ),
        (
            ProfileProtocol::Serial,
            <SerialProtocolProfile as StoredEntity>::KIND_DIR,
        ),
        (
            ProfileProtocol::Rdp,
            <RdpProtocolProfile as StoredEntity>::KIND_DIR,
        ),
        (
            ProfileProtocol::Vnc,
            <VncProtocolProfile as StoredEntity>::KIND_DIR,
        ),
        (
            ProfileProtocol::Ftp,
            <FtpProtocolProfile as StoredEntity>::KIND_DIR,
        ),
        (
            ProfileProtocol::LocalShell,
            <LocalShellProtocolProfile as StoredEntity>::KIND_DIR,
        ),
    ] {
        assert_eq!(dir, format!("profiles/protocol/{}", protocol.slug()));
    }
}

#[test]
fn a_session_protocol_maps_to_its_kind() {
    for protocol in ProfileProtocol::ALL {
        assert_eq!(ProfileProtocol::of(&config(protocol)), protocol);
    }
}

#[test]
fn a_profile_of_another_kind_does_not_load() {
    let data = Data::new();
    let telnet = data.profiles::<TelnetProtocolProfile>();
    let ssh = data.profiles::<SshProtocolProfile>();
    let stored = add(&telnet, "T");

    assert!(ssh.store.load(stored.id).is_err());
    let ssh_session = session("s", ProfileProtocol::Ssh, Some(stored.id));
    assert_eq!(
        SshProtocolProfile::referenced_by(&ssh_session),
        Some(stored.id),
        "the session field is read as is; resolving it is the resolver's job"
    );
    assert_eq!(
        TelnetProtocolProfile::referenced_by(&ssh_session),
        None,
        "an SSH session never uses a Telnet profile"
    );
}

// Built-ins

const PINNED: [(ProfileProtocol, &str, &str); 9] = [
    (
        ProfileProtocol::Ssh,
        "1c0cddbf-21d5-5e7f-98ea-d9cfea072fc0",
        "Built-in (SSH)",
    ),
    (
        ProfileProtocol::Sftp,
        "9b1b8330-c085-56d0-adb3-b426d903aa8f",
        "Built-in (SFTP)",
    ),
    (
        ProfileProtocol::Scp,
        "75252c7e-b984-5f4c-859f-af8c5964655b",
        "Built-in (SCP)",
    ),
    (
        ProfileProtocol::Telnet,
        "b845254c-66c4-5547-89a5-fda49e8eccf5",
        "Built-in (Telnet)",
    ),
    (
        ProfileProtocol::Serial,
        "3fd823fb-4cde-5c7b-830d-38d25d5bd136",
        "Built-in (Serial)",
    ),
    (
        ProfileProtocol::Rdp,
        "993aab69-4ba2-5e77-adda-1262ab07c5d4",
        "Built-in (RDP)",
    ),
    (
        ProfileProtocol::Vnc,
        "c31007bf-ceb9-539b-af00-bcee3cc0651f",
        "Built-in (VNC)",
    ),
    (
        ProfileProtocol::Ftp,
        "32a26b9d-fa33-5c00-8529-084fa2004860",
        "Built-in (FTP)",
    ),
    (
        ProfileProtocol::LocalShell,
        "7fd58454-3dc9-59f1-922d-96b6bb2debaa",
        "Built-in (Local shell)",
    ),
];

#[test]
fn the_built_in_ids_and_names_are_pinned() {
    for (protocol, id, name) in PINNED {
        assert_eq!(protocol.builtin_id().0.to_string(), id, "{protocol:?}");
        assert_eq!(protocol.builtin_id().0.get_version_num(), 5);
        assert_eq!(protocol.builtin_name(), name);
        assert_eq!(
            ProfileProtocol::of_builtin(protocol.builtin_id()),
            Some(protocol)
        );
    }
}

#[test]
fn every_kind_is_pinned_once_and_its_name_is_its_slug() {
    assert_eq!(PINNED.len(), ProfileProtocol::ALL.len());
    let ids: std::collections::HashSet<_> = ProfileProtocol::ALL
        .into_iter()
        .map(ProfileProtocol::builtin_id)
        .collect();
    assert_eq!(ids.len(), ProfileProtocol::ALL.len(), "the ids are unique");
    for protocol in ProfileProtocol::ALL {
        let name = serde_json::to_value(protocol).expect("serialize");
        assert_eq!(name, protocol.slug(), "{protocol:?}");
        assert_eq!(
            serde_json::from_value::<ProfileProtocol>(name).expect("deserialize"),
            protocol
        );
    }
}

#[test]
fn the_local_shell_kind_has_only_the_terminal_and_tab_text_groups() {
    let mut builtin = LocalShellProtocolProfile::builtin_profile();
    assert_eq!(ProfileProtocol::LocalShell.slug(), "local-shell");
    assert_eq!(ProfileProtocol::LocalShell.label(), "Local shell");
    assert!(builtin.problems().is_empty(), "{:?}", builtin.problems());
    assert!(builtin.credentials().is_empty());
    assert!(builtin.terminal().is_some() && builtin.tab_title_mut().is_some());
    assert!(builtin.keepalive().is_none() && builtin.ssh().is_none());
    assert!(builtin.remote_desktop_mut().is_none());
    let blank = LocalShellProtocolProfile::blank("Mine".to_owned());
    assert!(blank.problems().is_empty());
    assert_eq!(
        toml::to_string(&blank)
            .expect("toml")
            .lines()
            .filter(|line| line.starts_with('['))
            .count(),
        0,
        "an empty profile writes no group"
    );
}

fn built_in_behaviour<P: ProtocolKind + ProtocolProfile>() {
    let protocol = P::PROTOCOL;
    let data = Data::new();
    let mut profiles = data.profiles::<P>();
    let builtin_id = protocol.builtin_id();

    let entries = profiles.store.list().expect("list");
    assert_eq!(entries.len(), 1, "{protocol:?}");
    assert_eq!(entries[0].id, builtin_id);
    assert_eq!(entries[0].name, protocol.builtin_name());
    assert!(entries[0].builtin);
    assert_eq!(
        profiles.store.load(builtin_id).expect("load").profile_id(),
        builtin_id
    );

    let builtin = P::builtin(builtin_id).expect("built-in");
    assert_eq!(
        profiles
            .store
            .save_validated(&builtin, &ProtocolProfileValidator),
        Err(SaveError::BuiltIn)
    );
    assert_eq!(
        profiles.delete(builtin_id, None).unwrap_err(),
        DeleteError::BuiltIn
    );
    profiles
        .set_default(Some(builtin_id))
        .expect("a built-in can be the default");
    assert_eq!(profiles.default_id(), Some(builtin_id));
    assert!(
        builtin.problems().is_empty(),
        "{protocol:?}: the built-in is valid"
    );

    let other = ProfileProtocol::ALL
        .into_iter()
        .find(|p| *p != protocol)
        .expect("another protocol");
    assert!(
        profiles.store.load(other.builtin_id()).is_err(),
        "the built-in of another kind is not this kind's"
    );
}

#[test]
fn every_kind_serves_its_read_only_built_in() {
    built_in_behaviour::<SshProtocolProfile>();
    built_in_behaviour::<SftpProtocolProfile>();
    built_in_behaviour::<ScpProtocolProfile>();
    built_in_behaviour::<TelnetProtocolProfile>();
    built_in_behaviour::<SerialProtocolProfile>();
    built_in_behaviour::<RdpProtocolProfile>();
    built_in_behaviour::<VncProtocolProfile>();
    built_in_behaviour::<FtpProtocolProfile>();
    built_in_behaviour::<LocalShellProtocolProfile>();
}

#[test]
fn the_built_in_overlays_are_the_complete_baselines() {
    let ssh = SshProtocolProfile::builtin_profile();
    assert_eq!(
        ssh.ssh,
        SshConnectionOverrides::complete(&SshConnectionSettings::builtin())
    );
    assert_eq!(
        ssh.endpoint,
        EndpointOverrides::complete(&EndpointSettings::SSH)
    );
    assert_eq!(
        ssh.connect_through,
        ConnectThroughOverrides::complete(&ConnectThroughSettings::builtin())
    );
    let (settings, sources) = SshConnectionOverrides::fold(
        &[(Source::Profile, &ssh.ssh)],
        &SshConnectionSettings::builtin(),
    );
    assert_eq!(settings, SshConnectionSettings::builtin());
    assert_eq!(sources.auth_method, Source::Profile);

    assert_eq!(
        SftpProtocolProfile::builtin_profile().endpoint.port,
        Some(22)
    );
    assert_eq!(
        TelnetProtocolProfile::builtin_profile().endpoint.port,
        Some(23)
    );
    assert_eq!(
        RdpProtocolProfile::builtin_profile().endpoint.port,
        Some(3389)
    );
    assert_eq!(
        VncProtocolProfile::builtin_profile().endpoint.port,
        Some(5900)
    );
    assert_eq!(
        FtpProtocolProfile::builtin_profile().endpoint.port,
        None,
        "the FTP port follows the resolved security"
    );
}

#[test]
fn duplicating_copies_only_the_units_that_are_set() {
    let mut profile = SshProtocolProfile::blank("Base".to_owned());
    profile.ssh.auth_method = Some(SshAuthMethod::Agent);

    let copy = profile.duplicate("Copy".to_owned());

    assert_ne!(copy.id, profile.id);
    assert_eq!(copy.name, "Copy");
    assert_eq!(copy.ssh.auth_method, Some(SshAuthMethod::Agent));
    assert_eq!(copy.endpoint, EndpointOverrides::default());

    let from_builtin = SshProtocolProfile::builtin_profile().duplicate("Full".to_owned());
    assert_eq!(from_builtin.ssh, SshProtocolProfile::builtin_profile().ssh);
    assert_eq!(from_builtin.endpoint.port, Some(22));
    assert!(!SshProtocolProfile::is_builtin(from_builtin.id));
}

// Defaults

#[test]
fn each_kind_keeps_its_own_default() {
    let data = Data::new();
    let mut ssh = data.profiles::<SshProtocolProfile>();
    let mut telnet = data.profiles::<TelnetProtocolProfile>();
    let (a, b) = (add(&ssh, "A"), add(&telnet, "B"));

    ssh.set_default(Some(a.id)).expect("set");
    assert_eq!(telnet.default_id(), None, "independent of the others");
    telnet.set_default(Some(b.id)).expect("set");

    assert_eq!(ssh.default_id(), Some(a.id));
    assert_eq!(telnet.default_id(), Some(b.id));
    let sftp = data.profiles::<SftpProtocolProfile>();
    assert_eq!(
        sftp.default_id(),
        None,
        "SFTP does not read the SSH default"
    );
    assert!(data.defaults_file().is_file());
}

#[test]
fn deleting_the_default_clears_only_that_pointer() {
    let data = Data::new();
    let mut ssh = data.profiles::<SshProtocolProfile>();
    let mut telnet = data.profiles::<TelnetProtocolProfile>();
    let (a, b) = (add(&ssh, "A"), add(&telnet, "B"));
    ssh.set_default(Some(a.id)).expect("set");
    telnet.set_default(Some(b.id)).expect("set");

    let outcome = ssh.delete(a.id, None).expect("delete");

    assert_eq!(outcome.default, DefaultChange::Cleared);
    assert_eq!(ssh.default_id(), None);
    assert_eq!(telnet.default_id(), Some(b.id));
    let again = data.profiles::<TelnetProtocolProfile>();
    assert_eq!(again.default_id(), Some(b.id));
}

#[test]
fn a_default_set_from_another_handle_is_kept() {
    let data = Data::new();
    let mut first = data.profiles::<SshProtocolProfile>();
    let mut second = data.profiles::<RdpProtocolProfile>();
    let rdp = RdpProtocolProfile::blank("R".to_owned());
    second.set_default(Some(rdp.id)).expect("set");
    let ssh = SshProtocolProfile::blank("S".to_owned());

    first.set_default(Some(ssh.id)).expect("set");

    assert_eq!(second.default_id(), Some(rdp.id));
    let saved: ProtocolDefaults =
        toml::from_str(&std::fs::read_to_string(data.defaults_file()).expect("read"))
            .expect("parse");
    assert_eq!(saved.ssh, Some(ssh.id));
    assert_eq!(saved.rdp, Some(rdp.id));
    assert_eq!(saved.telnet, None);
}

#[test]
fn the_existing_defaults_file_is_not_touched() {
    let data = Data::new();
    let mut colors = data.profiles::<ColorProfile>();
    let color = add(&colors, "C");
    let file = data.root().join("profiles").join("defaults.toml");
    let before = format!("color = \"{}\"\nschema_version = 1\n", color.id.0);
    std::fs::write(&file, &before).expect("an older build's file");

    assert!(colors.set_default(None).is_err(), "no color default to set");
    colors
        .delete(color.id, None)
        .expect("delete the color profile");
    let mut ssh = data.profiles::<SshProtocolProfile>();
    let profile = add(&ssh, "S");
    ssh.set_default(Some(profile.id)).expect("set");
    ssh.delete(profile.id, None).expect("delete");

    assert_eq!(std::fs::read_to_string(&file).expect("read"), before);
}

#[test]
fn protocol_defaults_do_not_create_the_existing_defaults_file() {
    let data = Data::new();
    let mut ssh = data.profiles::<SshProtocolProfile>();
    ssh.set_default(Some(SshProtocolProfile::blank("S".to_owned()).id))
        .expect("set");

    assert!(!data.root().join("profiles").join("defaults.toml").exists());
}

#[test]
fn a_damaged_protocol_defaults_file_is_replaced_by_the_next_change() {
    let data = Data::new();
    let dir = data.root().join("profiles").join("protocol");
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(data.defaults_file(), "{{ broken").expect("write");
    let mut ssh = data.profiles::<SshProtocolProfile>();
    assert_eq!(ssh.default_id(), None);
    let id = SshProtocolProfile::blank("S".to_owned()).id;

    ssh.set_default(Some(id)).expect("set");

    assert_eq!(data.profiles::<SshProtocolProfile>().default_id(), Some(id));
}

#[test]
fn the_defaults_of_every_kind_share_one_file() {
    let data = Data::new();
    let mut ssh = <ProtocolDefaultsStore as DefaultFor<SshProtocolProfile>>::open_for(data.root())
        .expect("open");
    let id = ProtocolProfileId::random();
    DefaultFor::<SshProtocolProfile>::set(&mut ssh, Some(id)).expect("set");

    let telnet =
        <ProtocolDefaultsStore as DefaultFor<TelnetProtocolProfile>>::open_for(data.root())
            .expect("open");

    assert_eq!(DefaultFor::<TelnetProtocolProfile>::get(&telnet), None);
    assert_eq!(DefaultFor::<SshProtocolProfile>::get(&telnet), Some(id));
}

// Delete guard

#[test]
fn a_session_naming_a_profile_blocks_its_delete_until_a_replacement_is_named() {
    let data = Data::new();
    let mut profiles = data.profiles::<SshProtocolProfile>();
    let used = add(&profiles, "used");
    let user = session("core-sw", ProfileProtocol::Ssh, Some(used.id));
    data.save(&user);

    assert_eq!(
        profiles.delete(used.id, None).unwrap_err(),
        DeleteError::Referenced(vec![Referrer::session(user.id, "core-sw".to_owned())])
    );
    assert!(profiles.store.load(used.id).is_ok());

    let outcome = profiles.delete(used.id, Some(None)).expect("fall back");

    assert_eq!(outcome.reassigned, 1);
    assert_eq!(data.session(&user).protocol_profile, None, "the default");
}

#[test]
fn a_session_can_move_to_another_profile_of_the_kind() {
    let data = Data::new();
    let mut profiles = data.profiles::<TelnetProtocolProfile>();
    let (used, next) = (add(&profiles, "used"), add(&profiles, "next"));
    let user = session("t", ProfileProtocol::Telnet, Some(used.id));
    data.save(&user);

    profiles.delete(used.id, Some(Some(next.id))).expect("move");

    assert_eq!(data.session(&user).protocol_profile, Some(next.id));
}

#[test]
fn a_session_of_another_protocol_never_counts() {
    let data = Data::new();
    let mut profiles = data.profiles::<SshProtocolProfile>();
    let target = add(&profiles, "target");
    let stray = session("stray", ProfileProtocol::Telnet, Some(target.id));
    data.save(&stray);

    assert!(
        profiles
            .store
            .referrers(target.id)
            .expect("users")
            .is_empty()
    );
    let outcome = profiles.delete(target.id, None).expect("delete");

    assert_eq!(outcome.reassigned, 0);
    assert_eq!(
        data.session(&stray).protocol_profile,
        Some(target.id),
        "the stray reference is left alone"
    );
}

/// Deleting a profile of kind `P` that a stored SSH protocol profile points at.
fn referenced_by_protocol_profiles<P>(
    make: impl Fn(&Profiles<P>) -> P,
    point: impl Fn(&mut SshProtocolProfile, P::Id),
    pointing_at: impl Fn(&SshProtocolProfile) -> Option<P::Id>,
) where
    P: ProfileKind,
    P::Id: Copy,
{
    let data = Data::new();
    let mut targets = data.profiles::<P>();
    let used = make(&targets);
    let other = make(&targets);
    let protocol_profiles = data.profiles::<SshProtocolProfile>();
    let mut holder = SshProtocolProfile::blank("Holder".to_owned());
    point(&mut holder, used.id());
    protocol_profiles.store.save(&holder).expect("save");

    let DeleteError::Referenced(users) = targets.store.delete(used.id(), None).unwrap_err() else {
        panic!("a protocol profile references it");
    };
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].name, "Holder (SSH profile)");
    assert_eq!(
        users[0].protocol_profile,
        Some((ProfileProtocol::Ssh, holder.id))
    );

    // Moving to another profile rewrites the unit.
    targets
        .delete(used.id(), Some(Some(other.id())))
        .expect("move");
    let stored = protocol_profiles.store.load(holder.id).expect("load");
    assert_eq!(pointing_at(&stored), Some(other.id()));

    // Falling back to the default leaves the unit unset, so it inherits.
    targets.delete(other.id(), Some(None)).expect("unset");
    let stored = protocol_profiles.store.load(holder.id).expect("load");
    assert_eq!(pointing_at(&stored), None);
}

fn unique_name(prefix: &str) -> String {
    format!("{prefix}{}", ProtocolProfileId::random().0)
}

#[test]
fn a_colour_profile_a_protocol_profile_uses_needs_a_replacement() {
    referenced_by_protocol_profiles::<ColorProfile>(
        |profiles| add(profiles, &unique_name("c")),
        |holder, id| holder.terminal.color_profile = Some(ProfileChoice::Use(id)),
        |holder| match holder.terminal.color_profile {
            Some(ProfileChoice::Use(id)) => Some(id),
            _ => None,
        },
    );
}

#[test]
fn a_highlight_profile_a_protocol_profile_uses_needs_a_replacement() {
    referenced_by_protocol_profiles::<HighlightProfile>(
        |profiles| add(profiles, &unique_name("h")),
        |holder, id| holder.terminal.highlight_profile = Some(ProfileChoice::Use(id)),
        |holder| match holder.terminal.highlight_profile {
            Some(ProfileChoice::Use(id)) => Some(id),
            _ => None,
        },
    );
}

#[test]
fn a_keepalive_profile_a_protocol_profile_uses_needs_a_replacement() {
    referenced_by_protocol_profiles::<KeepaliveProfile>(
        |profiles| add(profiles, &unique_name("k")),
        |holder, id| holder.keepalive.keepalive = Some(ProfileChoice::Use(id)),
        |holder| match holder.keepalive.keepalive {
            Some(ProfileChoice::Use(id)) => Some(id),
            _ => None,
        },
    );
}

#[test]
fn a_key_mapping_a_protocol_profile_uses_needs_a_replacement() {
    referenced_by_protocol_profiles::<KeyMappingProfile>(
        |profiles| add(profiles, &unique_name("m")),
        |holder, id| holder.terminal.key_mapping_profile = Some(ProfileChoice::Use(id)),
        |holder| match holder.terminal.key_mapping_profile {
            Some(ProfileChoice::Use(id)) => Some(id),
            _ => None,
        },
    );
}

#[test]
fn an_algorithm_profile_a_protocol_profile_uses_needs_a_replacement() {
    referenced_by_protocol_profiles::<SshConfigProfile>(
        |profiles| add(profiles, &unique_name("a")),
        |holder, id| holder.ssh.algorithms = Some(AlgorithmChoice::Profile(id)),
        |holder| match holder.ssh.algorithms {
            Some(AlgorithmChoice::Profile(id)) => Some(id),
            _ => None,
        },
    );
}

#[test]
fn a_unit_that_says_no_profile_is_not_a_use() {
    let data = Data::new();
    let colors = data.profiles::<ColorProfile>();
    let color = add(&colors, "C");
    let protocol_profiles = data.profiles::<SshProtocolProfile>();
    let mut holder = SshProtocolProfile::blank("Off".to_owned());
    holder.terminal.color_profile = Some(ProfileChoice::Off);
    protocol_profiles.store.save(&holder).expect("save");

    assert!(colors.store.referrers(color.id).expect("users").is_empty());
}

#[test]
fn sessions_and_protocol_profiles_are_both_reported_and_rewritten() {
    let data = Data::new();
    let mut colors = data.profiles::<ColorProfile>();
    let used = add(&colors, "used");
    let mut with_color = session("s", ProfileProtocol::Ssh, None);
    with_color.terminal.color_profile = Some(ProfileChoice::Use(used.id));
    data.save(&with_color);
    let protocol_profiles = data.profiles::<TelnetProtocolProfile>();
    let mut holder = TelnetProtocolProfile::blank("Holder".to_owned());
    holder.terminal.color_profile = Some(ProfileChoice::Use(used.id));
    protocol_profiles.store.save(&holder).expect("save");

    let DeleteError::Referenced(users) = colors.store.delete(used.id, None).unwrap_err() else {
        panic!("referenced");
    };
    assert_eq!(users.len(), 2);
    assert_eq!(users[0].protocol_profile, None, "sessions first");

    let outcome = colors.delete(used.id, Some(None)).expect("delete");

    assert_eq!(outcome.reassigned, 2);
    assert_eq!(data.session(&with_color).terminal.color_profile, None);
    assert_eq!(
        protocol_profiles
            .store
            .load(holder.id)
            .expect("load")
            .terminal
            .color_profile,
        None
    );
}

// Wire

fn session_file(data: &Data, session: &Session) -> std::path::PathBuf {
    data.root()
        .join("sessions")
        .join(format!("{}.toml", session.id.0))
}

#[test]
fn a_session_without_a_protocol_profile_saves_byte_identical() {
    let data = Data::new();
    let mut original = session("plain", ProfileProtocol::Ssh, None);
    original.notes = "n".to_owned();
    data.save(&original);
    let path = session_file(&data, &original);
    let first = std::fs::read_to_string(&path).expect("read");
    assert!(!first.contains("protocol_profile"), "{first}");

    let loaded = data.session(&original);
    data.save(&loaded);

    assert_eq!(loaded, original);
    assert_eq!(std::fs::read_to_string(&path).expect("read"), first);
}

#[test]
fn a_session_with_a_protocol_profile_round_trips() {
    let data = Data::new();
    let id = ProtocolProfileId::random();
    let original = session("named", ProfileProtocol::Telnet, Some(id));
    data.save(&original);

    let text = std::fs::read_to_string(session_file(&data, &original)).expect("read");

    assert!(
        text.contains(&format!("protocol_profile = \"{}\"", id.0)),
        "{text}"
    );
    assert_eq!(data.session(&original).protocol_profile, Some(id));
}

#[test]
fn a_profile_file_with_only_a_name_loads_sparse() {
    let data = Data::new();
    let profiles = data.profiles::<SshProtocolProfile>();
    let id = ProtocolProfileId::random();
    let dir = data.root().join("profiles").join("protocol").join("ssh");
    std::fs::write(
        dir.join(format!("{}.toml", id.0)),
        format!("id = \"{}\"\nname = \"Sparse\"\nschema_version = 1\n", id.0),
    )
    .expect("write");

    let loaded = profiles.store.load(id).expect("load");

    assert_eq!(
        loaded,
        SshProtocolProfile {
            id,
            ..SshProtocolProfile::blank("Sparse".to_owned())
        }
    );
}

#[test]
fn a_profile_serialises_only_the_groups_it_sets() {
    let data = Data::new();
    let profiles = data.profiles::<SshProtocolProfile>();
    let mut profile = SshProtocolProfile::blank("Sparse".to_owned());
    profile.ssh.auth_method = Some(SshAuthMethod::Agent);
    profile.endpoint.port = Some(2222);
    profiles.store.save(&profile).expect("save");
    let path = data
        .root()
        .join("profiles")
        .join("protocol")
        .join("ssh")
        .join(format!("{}.toml", profile.id.0));

    let text = std::fs::read_to_string(path).expect("read");

    assert!(
        text.contains("[ssh]") && text.contains("[endpoint]"),
        "{text}"
    );
    assert!(
        !text.contains("[login]") && !text.contains("[terminal]"),
        "{text}"
    );
    assert_eq!(profiles.store.load(profile.id).expect("load"), profile);
}

#[test]
fn blink_and_scrollback_round_trip_on_the_terminal_kinds() {
    fn check<P: ProtocolKind + ProtocolProfile + PartialEq + std::fmt::Debug + serde::Serialize>(
        data: &Data,
        set: impl FnOnce(&mut TerminalOverrides),
    ) {
        let profiles = data.profiles::<P>();
        let mut profile = P::blank("Quiet".to_owned());
        assert_eq!(profile.terminal().expect("terminal").cursor_blink, None);
        set(profile.terminal_mut().expect("terminal"));
        profiles.store.save(&profile).expect("save");
        assert_eq!(profiles.store.load(profile.id()).expect("load"), profile);
        let text = toml::to_string(&profile).expect("toml");
        assert!(
            text.contains("cursor_blink = false")
                && text.contains("text_blink = false")
                && text.contains("scrollback_lines = 3000"),
            "{text}"
        );
        assert!(
            P::builtin(P::PROTOCOL.builtin_id())
                .expect("built-in")
                .terminal()
                .is_some_and(|terminal| {
                    terminal.cursor_blink == Some(true)
                        && terminal.text_blink == Some(true)
                        && terminal.scrollback_lines == Some(10_000)
                }),
            "the built-in profile spells out the baseline"
        );
    }
    let set = |terminal: &mut TerminalOverrides| {
        terminal.cursor_blink = Some(false);
        terminal.text_blink = Some(false);
        terminal.scrollback_lines = Some(3000);
    };
    let data = Data::new();
    check::<SshProtocolProfile>(&data, set);
    check::<TelnetProtocolProfile>(&data, set);
    check::<SerialProtocolProfile>(&data, set);
    check::<LocalShellProtocolProfile>(&data, set);
}

#[test]
fn the_gateway_round_trips_on_the_rdp_kind_checks_its_host_and_an_older_profile_leaves_it_unset() {
    use crate::model::{GatewayCredential, RdpGateway, RdpGatewayChoice};

    let data = Data::new();
    let rdp = data.profiles::<RdpProtocolProfile>();
    let mut profile = RdpProtocolProfile::blank("Office".to_owned());
    let older = toml::to_string(&profile).expect("toml");
    assert!(!older.contains("gateway"), "{older}");
    assert_eq!(profile.rdp.gateway, None);
    let credential = CredentialRef::random();
    let via = RdpGatewayChoice::Via(RdpGateway {
        host: "gw.example.com".to_owned(),
        port: Some(8443),
        credential: GatewayCredential::Use(credential),
        usage: Default::default(),
        transport: Default::default(),
    });
    profile.rdp.gateway = Some(via.clone());
    rdp.store.save(&profile).expect("save");
    assert_eq!(rdp.store.load(profile.id).expect("load"), profile);
    assert_eq!(profile.credentials(), [credential]);
    assert!(profile.problems().is_empty(), "{:?}", profile.problems());
    let reloaded: RdpProtocolProfile = toml::from_str(&older).expect("an older file loads");
    assert_eq!(reloaded.rdp.gateway, None);
    assert_eq!(
        RdpProtocolProfile::builtin_profile().rdp.gateway,
        Some(RdpGatewayChoice::None),
        "the built-in profile spells out the baseline"
    );

    profile.rdp.gateway = Some(RdpGatewayChoice::Via(RdpGateway {
        host: "https://gw".to_owned(),
        port: None,
        credential: GatewayCredential::Ask,
        usage: Default::default(),
        transport: Default::default(),
    }));
    let problems = profile.problems();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].contains("gateway host"), "{problems:?}");
    assert!(profile.credentials().is_empty(), "asking holds no entry");
}

#[test]
fn the_action_bar_position_round_trips_on_the_rdp_kind_and_an_older_profile_leaves_it_unset() {
    let data = Data::new();
    let rdp = data.profiles::<RdpProtocolProfile>();
    let mut profile = RdpProtocolProfile::blank("Bottom bar".to_owned());
    let older = toml::to_string(&profile).expect("toml");
    assert!(!older.contains("action_bar_position"), "{older}");
    assert_eq!(profile.rdp.action_bar_position, None);
    profile.rdp.action_bar_position = Some(RdpBarPosition::Bottom);
    rdp.store.save(&profile).expect("save");
    assert_eq!(rdp.store.load(profile.id).expect("load"), profile);
    let text = toml::to_string(&profile).expect("toml");
    assert!(text.contains("action_bar_position = \"Bottom\""), "{text}");
    let reloaded: RdpProtocolProfile = toml::from_str(&older).expect("an older file loads");
    assert_eq!(reloaded.rdp.action_bar_position, None);
    assert_eq!(
        RdpProtocolProfile::builtin_profile()
            .rdp
            .action_bar_position,
        Some(RdpBarPosition::Left),
        "the built-in profile spells out the baseline"
    );
}

#[test]
fn the_cleartext_opt_in_round_trips_on_the_telnet_ftp_and_vnc_kinds() {
    let data = Data::new();
    let telnet = data.profiles::<TelnetProtocolProfile>();
    let mut profile = TelnetProtocolProfile::blank("Plain".to_owned());
    assert_eq!(profile.cleartext.allow_cleartext_credential, None);
    profile.cleartext.allow_cleartext_credential = Some(true);
    telnet.store.save(&profile).expect("save");
    assert_eq!(telnet.store.load(profile.id).expect("load"), profile);
    let text = toml::to_string(&profile).expect("toml");
    assert!(
        text.contains("[cleartext]\nallow_cleartext_credential = true"),
        "{text}"
    );

    let ftp = data.profiles::<FtpProtocolProfile>();
    let mut profile = FtpProtocolProfile::blank("Plain".to_owned());
    profile.cleartext.allow_cleartext_credential = Some(true);
    ftp.store.save(&profile).expect("save");
    assert_eq!(ftp.store.load(profile.id).expect("load"), profile);

    let vnc = data.profiles::<VncProtocolProfile>();
    let mut profile = VncProtocolProfile::blank("Plain".to_owned());
    profile.cleartext.allow_cleartext_credential = Some(false);
    vnc.store.save(&profile).expect("save");
    assert_eq!(vnc.store.load(profile.id).expect("load"), profile);

    assert_eq!(
        TelnetProtocolProfile::builtin_profile()
            .cleartext
            .allow_cleartext_credential,
        Some(false)
    );
}

// Validators

fn problems<P: ProtocolProfile>(profile: &P) -> Vec<String> {
    ProtocolProfileValidator
        .validate(profile)
        .err()
        .unwrap_or_default()
}

#[test]
fn a_port_of_zero_is_refused_and_one_is_not() {
    let mut profile = RdpProtocolProfile::blank("p".to_owned());
    profile.endpoint.port = Some(0);
    assert_eq!(problems(&profile), ["the port must not be 0"]);
    profile.endpoint.port = Some(1);
    assert!(problems(&profile).is_empty());
    profile.endpoint.port = Some(u16::MAX);
    assert!(problems(&profile).is_empty());
}

#[test]
fn user_names_follow_the_ftp_rules() {
    let mut profile = FtpProtocolProfile::blank("p".to_owned());
    for (name, ok) in [
        ("a".repeat(255), true),
        ("a".repeat(256), false),
        (String::new(), true),
        ("bad\nname".to_owned(), false),
        ("alice".to_owned(), true),
    ] {
        profile.login.user_name = Some(name.clone());
        assert_eq!(problems(&profile).is_empty(), ok, "{name:?}");
    }
}

#[test]
fn connect_through_rules_are_the_proxy_rules() {
    let mut profile = SshProtocolProfile::blank("p".to_owned());
    let cred = Some(CredentialRef::random());
    let socks4 = |credential| ProxyRef::Socks {
        host: "p".to_owned(),
        port: 1080,
        credential,
        username: None,
        version: SocksVersion::V4,
    };
    for (choice, ok) in [
        (ProxyChoice::Direct, true),
        (ProxyChoice::Via(socks4(None)), true),
        (ProxyChoice::Via(socks4(cred)), false),
        (
            ProxyChoice::Via(ProxyRef::Session(SessionId::random())),
            true,
        ),
        (ProxyChoice::Via(ProxyRef::http("h", 3128, cred)), true),
        (
            ProxyChoice::Via(ProxyRef::Http {
                host: "h".to_owned(),
                port: 3128,
                credential: None,
                username: Some("u".repeat(256)),
            }),
            false,
        ),
    ] {
        profile.connect_through.connect_through = Some(choice.clone());
        assert_eq!(problems(&profile).is_empty(), ok, "{choice:?}");
    }
}

#[test]
fn forwards_are_validated_one_by_one_and_an_empty_list_passes() {
    let mut profile = SshProtocolProfile::blank("p".to_owned());
    let local = |remote_port| PortForwardSpec::Local {
        bind_addr: "127.0.0.1".to_owned(),
        bind_port: 8080,
        remote_host: "db".to_owned(),
        remote_port,
        allow_non_loopback_bind: false,
    };
    profile.ssh_extras.forwards = Some(Vec::new());
    assert!(problems(&profile).is_empty());
    profile.ssh_extras.forwards = Some(vec![local(5432)]);
    assert!(problems(&profile).is_empty());
    profile.ssh_extras.forwards = Some(vec![local(5432), local(0)]);
    let found = problems(&profile);
    assert_eq!(found.len(), 1);
    assert!(found[0].starts_with("port forward 2:"), "{found:?}");
}

#[test]
fn rdp_scale_has_a_range() {
    let mut profile = RdpProtocolProfile::blank("p".to_owned());
    for (scale, ok) in [
        (RdpScale::Percent(99), false),
        (RdpScale::Percent(100), true),
        (RdpScale::Percent(500), true),
        (RdpScale::Percent(501), false),
        (RdpScale::FollowOs, true),
    ] {
        profile.rdp.scale = Some(scale);
        assert_eq!(problems(&profile).is_empty(), ok, "{scale:?}");
    }
}

#[test]
fn the_connect_timeout_and_attempts_have_ranges_on_every_protocol_that_dials_out() {
    fn check<P: ProtocolKind + ProtocolProfile>() {
        let mut profile = P::blank("p".to_owned());
        let label = P::PROTOCOL.label();
        for (secs, valid) in [(0, false), (1, true), (300, true), (301, false)] {
            profile.connect_mut().expect(label).timeout_secs = Some(secs);
            assert_eq!(problems(&profile).is_empty(), valid, "{label} {secs} s");
        }
        profile.connect_mut().expect(label).timeout_secs = None;
        for (attempts, valid) in [(0, false), (1, true), (20, true), (21, false)] {
            profile.connect_mut().expect(label).attempts = Some(attempts);
            assert_eq!(
                problems(&profile).is_empty(),
                valid,
                "{label} {attempts} attempts"
            );
        }
    }
    check::<SshProtocolProfile>();
    check::<SftpProtocolProfile>();
    check::<ScpProtocolProfile>();
    check::<TelnetProtocolProfile>();
    check::<RdpProtocolProfile>();
    check::<VncProtocolProfile>();
    check::<FtpProtocolProfile>();
    assert!(
        SerialProtocolProfile::blank("p".to_owned())
            .connect()
            .is_none()
    );
    assert!(
        LocalShellProtocolProfile::blank("p".to_owned())
            .connect()
            .is_none()
    );
}

#[test]
fn the_telnet_terminal_type_is_printable_and_not_empty() {
    let mut profile = TelnetProtocolProfile::blank("p".to_owned());
    for (terminal_type, ok) in [
        ("xterm-256color", true),
        ("vt100", true),
        ("", false),
        ("x term", false),
        ("tab\t", false),
        ("t\u{e9}rm", false),
    ] {
        profile.telnet.terminal_type = Some(terminal_type.to_owned());
        assert_eq!(problems(&profile).is_empty(), ok, "{terminal_type:?}");
    }
}

#[test]
fn an_invalid_profile_is_not_saved() {
    let data = Data::new();
    let profiles = data.profiles::<RdpProtocolProfile>();
    let mut profile = RdpProtocolProfile::blank("bad".to_owned());
    profile.endpoint.port = Some(0);

    let result = profiles
        .store
        .save_validated(&profile, &ProtocolProfileValidator);

    assert!(matches!(result, Err(SaveError::Invalid(_))));
    assert!(profiles.store.load(profile.id).is_err());
}

#[test]
fn edit_saves_one_stored_profile_only_when_asked_and_refuses_a_built_in() {
    let data = Data::new();
    let root = data.dir.path();
    let telnet = TelnetProtocolProfile::empty("Lab".into());
    ProfileStore::<TelnetProtocolProfile>::open(root)
        .expect("open")
        .save(&telnet)
        .expect("save");
    let stores = ProtocolStores::open(root).expect("stores");
    let paste = |on: bool| {
        move |profile: &mut dyn ProtocolProfile| {
            let Some(terminal) = profile.terminal_mut() else {
                return false;
            };
            terminal.confirm_multiline_paste = Some(on);
            true
        }
    };

    let saved = stores.edit(ProfileProtocol::Telnet, telnet.id, &mut paste(false));
    let unchanged = stores.edit(ProfileProtocol::Telnet, telnet.id, &mut |_| false);

    assert_eq!((saved, unchanged), (Ok(true), Ok(false)));
    let stored = ProfileStore::<TelnetProtocolProfile>::open(root)
        .expect("open")
        .load(telnet.id)
        .expect("load");
    assert_eq!(stored.terminal.confirm_multiline_paste, Some(false));
    let builtin = ProfileProtocol::Telnet.builtin_id();
    assert_eq!(
        stores.edit(ProfileProtocol::Telnet, builtin, &mut paste(true)),
        Err("built-in profiles are read-only".to_owned())
    );
    assert!(
        stores
            .edit(ProfileProtocol::Ssh, telnet.id, &mut paste(true))
            .is_err(),
        "the id is looked up among the profiles of the protocol named"
    );
}
