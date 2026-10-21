use std::path::{Path, PathBuf};

use tempfile::TempDir;

use super::*;
use crate::model::{
    CredentialChoice, CredentialRef, FtpSecurity, ProfileProtocol, ProtocolConfig,
    ProtocolProfileId, SessionId, SshAuthMethod, TransferMode,
};

/// A data folder, a config folder and a backup folder of one install.
struct Install {
    root: TempDir,
}

impl Install {
    fn new() -> Self {
        let install = Self {
            root: tempfile::tempdir().expect("tempdir"),
        };
        fs::create_dir_all(install.sessions_dir()).expect("sessions dir");
        fs::create_dir_all(install.config()).expect("config dir");
        install
    }

    fn data(&self) -> PathBuf {
        self.root.path().join("data")
    }

    fn config(&self) -> PathBuf {
        self.root.path().join("config")
    }

    fn backups(&self) -> PathBuf {
        self.data().join("backups")
    }

    fn sessions_dir(&self) -> PathBuf {
        self.data().join("sessions")
    }

    fn runner(&self) -> MigrationRunner {
        MigrationRunner::new(&self.data(), &self.config(), &self.backups())
    }

    /// Writes a session file as an older build left it; returns its id.
    fn write_session(&self, text: &str) -> SessionId {
        let id = toml::from_str::<Session>(text).expect("a session").id;
        fs::write(self.session_path(id), text).expect("write the session");
        id
    }

    fn session_path(&self, id: SessionId) -> PathBuf {
        self.sessions_dir().join(format!("{}.toml", id.0))
    }

    fn session_text(&self, id: SessionId) -> String {
        fs::read_to_string(self.session_path(id)).expect("read the session")
    }

    /// The session as the file now holds it, read without the store's migration.
    fn stored(&self, id: SessionId) -> Session {
        toml::from_str(&self.session_text(id)).expect("a session")
    }

    fn profile_set(&self) -> ProtocolProfileSet {
        ProtocolProfileSet::load(&self.data(), &PolicyBaseline::default(), None)
    }

    fn snapshots(&self) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(self.backups()) else {
            return Vec::new();
        };
        entries
            .map(|entry| entry.expect("entry").path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(SNAPSHOT_PREFIX))
            })
            .collect()
    }

    fn applied(&self) -> Vec<u32> {
        read_record(&self.runner().record_store().expect("record")).applied
    }

    fn default_of<P: ProtocolKind>(&self) -> Option<P> {
        let profiles = Profiles::<P>::open(&self.data()).expect("profiles");
        let id = profiles.default_id()?;
        Some(profiles.store.load(id).expect("the default loads"))
    }
}

/// The frozen v1 session files, one per id.
fn v1_fixtures() -> Vec<String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sessions_v1");
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .expect("fixtures")
        .map(|entry| entry.expect("entry").path())
        .collect();
    paths.sort();
    let mut seen = Vec::new();
    paths
        .into_iter()
        .map(|path| fs::read_to_string(path).expect("fixture"))
        .filter(|text| {
            let id = toml::from_str::<Session>(text).expect("a v1 session").id;
            let fresh = !seen.contains(&id);
            seen.push(id);
            fresh
        })
        .collect()
}

/// What `session` connects with: its host or device and the effective value of every unit its
/// protocol uses.
fn effective(
    set: &ProtocolProfileSet,
    session: &Session,
) -> (Option<String>, Option<String>, Layer) {
    let resolved = set.resolve(session);
    (
        resolved.host.map(str::to_owned),
        resolved.device.map(str::to_owned),
        Layer::complete(&resolved),
    )
}

/// The standard port of `protocol` (FTP: of its security); `None` for serial.
fn standard_port(protocol: &ProtocolConfig) -> Option<u16> {
    match protocol {
        ProtocolConfig::Ssh(_) | ProtocolConfig::Sftp(_) | ProtocolConfig::Scp(_) => Some(22),
        ProtocolConfig::Telnet(_) => Some(23),
        ProtocolConfig::Rdp(_) => Some(3389),
        ProtocolConfig::Vnc(_) => Some(5900),
        ProtocolConfig::Ftp(c) => Some(c.settings().security.default_port()),
        ProtocolConfig::Serial(_) => None,
    }
}

const SSH_V1: &str = r#"id = "11111111-0000-4000-8000-000000000001"
name = "lab"
tags = []
schema_version = 1

[protocol]
protocol = "Ssh"
host = "lab.example"
port = 22
auth_method = "PublicKey"
transfer_mode = "Sftp"

[protocol.options]
forwards = []
agent_forwarding = true
delegate_credentials = false

[protocol.options.x11]
mode = "off"
screen = 0

[terminal]
logging = "inherit"
"#;

#[test]
fn a_v1_install_moves_to_schema_2_once_after_a_snapshot() {
    let install = Install::new();
    let before_set = install.profile_set();
    let fixtures = v1_fixtures();
    let ids: Vec<SessionId> = fixtures
        .iter()
        .map(|text| install.write_session(text))
        .collect();
    let defaults = install.data().join("profiles").join("defaults.toml");
    fs::create_dir_all(defaults.parent().expect("parent")).expect("profiles dir");
    fs::write(&defaults, "schema_version = 1\n").expect("defaults");
    let settings = install.config().join(SETTINGS_FILE_NAME);
    fs::write(&settings, "schema_version = 1\n").expect("settings");

    let outcome = install.runner().run();

    assert_eq!(outcome.failure, None);
    assert_eq!(outcome.applied, STEPS.to_vec());
    assert_eq!(outcome.sessions_rewritten, fixtures.len());
    let snapshot = outcome.snapshot.clone().expect("a snapshot");
    assert_eq!(install.snapshots(), vec![snapshot.clone()]);
    for (text, id) in fixtures.iter().zip(&ids) {
        let copy = snapshot.join("sessions").join(format!("{}.toml", id.0));
        assert_eq!(&fs::read_to_string(copy).expect("copied"), text);
    }
    assert_eq!(
        fs::read_to_string(snapshot.join("profiles").join("defaults.toml")).expect("copied"),
        "schema_version = 1\n"
    );
    assert_eq!(
        fs::read_to_string(snapshot.join(SETTINGS_FILE_NAME)).expect("copied"),
        "schema_version = 1\n"
    );

    let after_set = install.profile_set();
    for (text, id) in fixtures.iter().zip(&ids) {
        let before: Session = toml::from_str(text).expect("v1");
        let after = install.stored(*id);
        assert_eq!(after.schema_version, 2, "{text}");
        assert_eq!(
            effective(&after_set, &after),
            effective(&before_set, &before),
            "{text}"
        );
        let port = |session: &Session| {
            session
                .protocol
                .endpoint_overrides()
                .and_then(|endpoint| endpoint.port)
        };
        let standard = standard_port(&before.protocol);
        assert_eq!(
            port(&after),
            port(&before).filter(|port| Some(*port) != standard),
            "the standard port inherits, any other stays: {text}"
        );
    }
    assert_eq!(install.applied(), STEPS.to_vec());

    let texts: Vec<String> = ids.iter().map(|id| install.session_text(*id)).collect();
    let again = install.runner().run();
    assert_eq!(
        again,
        MigrationOutcome::default(),
        "a second run does nothing"
    );
    assert_eq!(install.snapshots().len(), 1);
    let unchanged: Vec<String> = ids.iter().map(|id| install.session_text(*id)).collect();
    assert_eq!(unchanged, texts);
}

#[test]
fn each_protocol_gets_an_empty_default_profile() {
    let install = Install::new();

    let outcome = install.runner().run();

    assert_eq!(outcome.failure, None);
    assert_eq!(outcome.snapshot, None, "a new install has nothing to copy");
    fn empty<P: ProtocolKind>(install: &Install) {
        let profile = install.default_of::<P>().expect("a default");
        assert_eq!(profile.name(), DEFAULT_PROFILE_NAME);
        let text = toml::to_string(&profile).expect("toml");
        let keys: Vec<&str> = text
            .lines()
            .filter_map(|line| line.split_once(" = ").map(|(key, _)| key))
            .collect();
        assert_eq!(keys, ["id", "name", "schema_version"], "{text}");
        assert!(!text.contains('['), "the profile sets nothing: {text}");
    }
    empty::<SshProtocolProfile>(&install);
    empty::<SftpProtocolProfile>(&install);
    empty::<ScpProtocolProfile>(&install);
    empty::<TelnetProtocolProfile>(&install);
    empty::<SerialProtocolProfile>(&install);
    empty::<RdpProtocolProfile>(&install);
    empty::<VncProtocolProfile>(&install);
    empty::<FtpProtocolProfile>(&install);
}

#[test]
fn a_taken_name_and_an_existing_default_are_kept() {
    let install = Install::new();
    let ssh = Profiles::<SshProtocolProfile>::open(&install.data()).expect("profiles");
    let named = SshProtocolProfile::empty(DEFAULT_PROFILE_NAME.to_owned());
    ssh.store.save(&named).expect("save");
    let mut telnet = Profiles::<TelnetProtocolProfile>::open(&install.data()).expect("profiles");
    let chosen = TelnetProtocolProfile::empty("Mine".to_owned());
    telnet.store.save(&chosen).expect("save");
    telnet.set_default(Some(chosen.id)).expect("default");

    install.runner().run();

    let ssh_default = install
        .default_of::<SshProtocolProfile>()
        .expect("a default");
    assert_ne!(
        ssh_default.id, named.id,
        "an unchosen profile is not made the default"
    );
    assert_eq!(ssh_default.name, format!("{DEFAULT_PROFILE_NAME} 2"));
    assert_eq!(
        install
            .default_of::<TelnetProtocolProfile>()
            .map(|profile| profile.id),
        Some(chosen.id)
    );
}

#[test]
fn baseline_values_inherit_and_every_other_value_stays_set() {
    let install = Install::new();
    let ssh = install.write_session(SSH_V1);
    let custom = install.write_session(
        &SSH_V1
            .replace(
                "11111111-0000-4000-8000-000000000001",
                "11111111-0000-4000-8000-000000000002",
            )
            .replace("port = 22", "port = 2222")
            .replace("\"PublicKey\"", "\"Password\""),
    );
    let ftp = |n: u32, security: &str, port: u16| {
        install.write_session(&format!(
            "id = \"11111111-0000-4000-8000-0000000001{n:02}\"\nname = \"f\"\ntags = []\n\
             schema_version = 1\n\n[protocol]\nprotocol = \"Ftp\"\nhost = \"files\"\n\
             port = {port}\nsecurity = \"{security}\"\npassive = true\n"
        ))
    };
    let implicit = ftp(1, "ImplicitTls", 990);
    let plain = ftp(2, "Plain", 21);
    let implicit_on_21 = ftp(3, "ImplicitTls", 21);

    install.runner().run();

    let ProtocolConfig::Ssh(c) = install.stored(ssh).protocol else {
        panic!("ssh");
    };
    assert_eq!((c.port, c.auth_method, c.transfer_mode), (None, None, None));
    assert_eq!((c.credential, c.proxy.clone()), (None, None));
    let options = &c.options;
    assert_eq!(options.forwards, None, "`forwards = []` is the baseline");
    assert_eq!(options.agent_forwarding, Some(true));
    assert_eq!(
        (options.delegate_credentials, options.x11.clone()),
        (None, None)
    );
    let text = install.session_text(ssh);
    for key in ["port", "auth_method", "transfer_mode", "forwards", "x11"] {
        assert!(!text.contains(&format!("{key} =")), "{key}: {text}");
    }

    let ProtocolConfig::Ssh(c) = install.stored(custom).protocol else {
        panic!("ssh");
    };
    assert_eq!(
        (c.port, c.auth_method),
        (Some(2222), Some(SshAuthMethod::Password))
    );
    assert_eq!(c.transfer_mode, None::<TransferMode>);

    let ftp_units = |id| match install.stored(id).protocol {
        ProtocolConfig::Ftp(c) => (c.port, c.security, c.passive),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        ftp_units(implicit),
        (None, Some(FtpSecurity::ImplicitTls), None)
    );
    assert_eq!(ftp_units(plain), (None, Some(FtpSecurity::Plain), None));
    assert_eq!(
        ftp_units(implicit_on_21),
        (Some(21), Some(FtpSecurity::ImplicitTls), None),
        "21 is not the port of implicit TLS"
    );
}

#[test]
fn a_session_whose_profile_sets_a_baseline_unit_keeps_its_values() {
    let install = Install::new();
    let mut profiles = Profiles::<SshProtocolProfile>::open(&install.data()).expect("profiles");
    let mut moved = SshProtocolProfile::empty("Moved".to_owned());
    moved.endpoint.port = Some(2200);
    profiles.store.save(&moved).expect("save");
    profiles.set_default(Some(moved.id)).expect("default");
    let id = install.write_session(SSH_V1);
    let before = effective(&install.profile_set(), &toml::from_str(SSH_V1).expect("v1"));

    install.runner().run();

    let after = install.stored(id);
    assert_eq!(after.schema_version, 2);
    assert_eq!(after.protocol.ssh().expect("ssh").port, Some(22));
    assert_eq!(
        after.protocol.ssh().expect("ssh").auth_method,
        Some(SshAuthMethod::PublicKey),
        "every value stays set, not only the one the profile changes"
    );
    assert_eq!(effective(&install.profile_set(), &after), before);
}

#[test]
fn a_session_naming_a_profile_that_sets_a_baseline_unit_keeps_its_values() {
    let install = Install::new();
    let profiles = Profiles::<SshProtocolProfile>::open(&install.data()).expect("profiles");
    let mut named = SshProtocolProfile::empty("Named".to_owned());
    named.login.credential = Some(CredentialChoice::Use(CredentialRef::random()));
    named.endpoint.port = Some(2200);
    profiles.store.save(&named).expect("save");
    let text = SSH_V1.replace(
        "schema_version = 1\n",
        &format!(
            "schema_version = 1\nprotocol_profile = \"{}\"\n",
            named.id.0
        ),
    );
    let id = install.write_session(&text);

    install.runner().run();

    let after = install.stored(id);
    assert_eq!(after.protocol.ssh().expect("ssh").port, Some(22));
    assert_eq!(after.protocol_profile, Some(named.id));
}

#[test]
fn a_failed_copy_leaves_the_files_and_the_step_unrecorded() {
    let install = Install::new();
    let id = install.write_session(SSH_V1);
    // A file where the backup folder belongs: the snapshot cannot be made.
    fs::write(install.backups(), "in the way").expect("block");

    let outcome = install.runner().run();

    let failure = outcome.failure.expect("a failure");
    assert_eq!(
        (failure.step, failure.snapshot),
        (SESSIONS_TO_SCHEMA_2, None)
    );
    assert!(outcome.applied.is_empty());
    assert_eq!(install.session_text(id), SSH_V1, "the v1 file is untouched");
    assert!(install.applied().is_empty());
    assert!(install.default_of::<SshProtocolProfile>().is_none());
    let loaded = TypedStore::<Session>::open(&install.data(), 1)
        .expect("store")
        .load(id)
        .expect("the v1 file still loads")
        .into_value();
    assert_eq!(loaded.schema_version, 2);
    assert_eq!(loaded.protocol.ssh().expect("ssh").port, Some(22));

    fs::remove_file(install.backups()).expect("unblock");
    let retried = install.runner().run();
    assert_eq!(retried.failure, None);
    assert_eq!(retried.applied, STEPS.to_vec());
    assert_eq!(install.stored(id).protocol.ssh().expect("ssh").port, None);
}

#[test]
fn an_unreadable_session_file_is_left_as_it_is() {
    let install = Install::new();
    let broken = install
        .sessions_dir()
        .join(format!("{}.toml", ProtocolProfileId::random().0));
    fs::write(&broken, "schema_version = 1\nname = ").expect("write");
    let id = install.write_session(SSH_V1);

    let outcome = install.runner().run();

    assert_eq!(outcome.failure, None);
    assert_eq!(outcome.sessions_rewritten, 1);
    assert_eq!(
        fs::read_to_string(&broken).expect("read"),
        "schema_version = 1\nname = "
    );
    assert_eq!(install.stored(id).schema_version, 2);
}

#[test]
fn the_record_lists_the_applied_steps() {
    let install = Install::new();
    install.runner().run();
    let text = fs::read_to_string(
        install
            .data()
            .join("profiles")
            .join("protocol")
            .join(RECORD_FILE),
    )
    .expect("record");
    assert!(text.contains("applied = ["), "{text}");
    let record: Record = toml::from_str(&text).expect("a record");
    assert_eq!(record.applied, STEPS.to_vec(), "{text}");
}

/// The four older default profiles: a stored color, keepalive and SSH algorithm profile and a
/// built-in highlight profile, named in `profiles/defaults.toml` as an older build wrote it.
struct OlderDefaults {
    color: ColorProfileId,
    highlight: HighlightProfileId,
    keepalive: KeepaliveProfileId,
    algorithms: SshConfigProfileId,
    file: PathBuf,
    text: String,
}

impl OlderDefaults {
    fn write(install: &Install) -> Self {
        let root = install.data();
        let color = ColorProfile::blank("Solarized".to_owned());
        ProfileStore::<ColorProfile>::open(&root)
            .expect("open")
            .save(&color)
            .expect("save");
        let keepalive = KeepaliveProfile::blank("Probe".to_owned());
        ProfileStore::<KeepaliveProfile>::open(&root)
            .expect("open")
            .save(&keepalive)
            .expect("save");
        let algorithms = SshConfigProfile::blank("Gear".to_owned());
        ProfileStore::<SshConfigProfile>::open(&root)
            .expect("open")
            .save(&algorithms)
            .expect("save");
        let highlight = crate::profiles::builtin::all()[0].profile.id;
        let text = format!(
            "color = \"{}\"\nhighlight = \"{}\"\nkeepalive = \"{}\"\nssh_config = \"{}\"\n\
             schema_version = 1\n",
            color.id.0, highlight.0, keepalive.id.0, algorithms.id.0
        );
        let file = root.join("profiles").join("defaults.toml");
        fs::write(&file, &text).expect("defaults");
        Self {
            color: color.id,
            highlight,
            keepalive: keepalive.id,
            algorithms: algorithms.id,
            file,
            text,
        }
    }

    /// What `session` got from these defaults before: each of the four units it leaves unset
    /// and its protocol has, set to the default.
    fn applied_to(&self, session: &Session, mut layer: Layer) -> Layer {
        let protocol = ProfileProtocol::of(&session.protocol);
        let terminal = &session.terminal;
        if ColorProfile::DEFAULT_IN.contains(&protocol) {
            if terminal.color_profile.is_none() {
                layer.terminal.color_profile = Some(ProfileChoice::Use(self.color));
            }
            if terminal.highlight_profile.is_none() {
                layer.terminal.highlight_profile = Some(ProfileChoice::Use(self.highlight));
            }
        }
        if KeepaliveProfile::DEFAULT_IN.contains(&protocol) && terminal.keepalive_profile.is_none()
        {
            layer.keepalive.keepalive = Some(ProfileChoice::Use(self.keepalive));
        }
        if let Some(ssh) = session.protocol.ssh()
            && ssh.algorithm_profile.is_none()
            && ssh.options.algorithm_override.is_none()
        {
            layer.ssh.algorithms = Some(AlgorithmChoice::Profile(self.algorithms));
        }
        layer
    }

    fn assert_untouched(&self) {
        assert_eq!(fs::read_to_string(&self.file).expect("read"), self.text);
    }
}

/// Records step 1 as applied, as an install that ran it at an earlier start.
fn at_step_1(install: &Install) {
    let dir = install.data().join("profiles").join("protocol");
    fs::create_dir_all(&dir).expect("mkdir");
    fs::write(dir.join(RECORD_FILE), "applied = [1]\nschema_version = 1\n").expect("record");
}

fn save<P: ProtocolKind>(install: &Install, profile: &P) {
    ProfileStore::<P>::open(&install.data())
        .expect("open")
        .save(profile)
        .expect("save");
}

fn stored<P: ProtocolKind>(install: &Install, id: ProtocolProfileId) -> P {
    ProfileStore::<P>::open(&install.data())
        .expect("open")
        .load(id)
        .expect("stored")
}

#[test]
fn a_v1_install_keeps_its_default_profiles_through_both_steps() {
    let install = Install::new();
    let before_set = install.profile_set();
    let fixtures = v1_fixtures();
    let ids: Vec<SessionId> = fixtures
        .iter()
        .map(|text| install.write_session(text))
        .collect();
    let older = OlderDefaults::write(&install);

    let outcome = install.runner().run();

    assert_eq!(outcome.failure, None);
    assert_eq!(outcome.applied, STEPS.to_vec());
    assert_eq!(install.snapshots().len(), 1, "one copy covers both steps");
    let snapshot = outcome.snapshot.clone().expect("a snapshot");
    assert_eq!(
        fs::read_to_string(snapshot.join("profiles").join("defaults.toml")).expect("copied"),
        older.text
    );
    assert_eq!(
        outcome.profiles_filled, 5,
        "the SSH, SFTP, SCP, Telnet and serial default profiles"
    );
    older.assert_untouched();
    let after_set = install.profile_set();
    for (text, id) in fixtures.iter().zip(&ids) {
        let before: Session = toml::from_str(text).expect("v1");
        let (host, device, layer) = effective(&before_set, &before);
        let wanted = (host, device, older.applied_to(&before, layer));
        assert_eq!(
            effective(&after_set, &install.stored(*id)),
            wanted,
            "{text}"
        );
    }
    let rdp = install
        .default_of::<RdpProtocolProfile>()
        .expect("a default");
    assert_eq!(
        rdp,
        RdpProtocolProfile {
            id: rdp.id,
            ..RdpProtocolProfile::empty(DEFAULT_PROFILE_NAME.to_owned())
        }
    );

    assert_eq!(install.runner().run(), MigrationOutcome::default());
}

#[test]
fn an_install_at_step_1_runs_only_step_2_and_fills_only_unset_units() {
    let install = Install::new();
    install.runner().run();
    let v1 = install.write_session(SSH_V1);
    let mut ssh_default = install
        .default_of::<SshProtocolProfile>()
        .expect("a default");
    ssh_default.terminal.color_profile = Some(ProfileChoice::Off);
    save(&install, &ssh_default);
    let mut named = SshProtocolProfile::empty("Gear".to_owned());
    let inline = AlgorithmChoice::Inline(crate::model::InlineAlgorithms::default());
    named.ssh.algorithms = Some(inline.clone());
    save(&install, &named);
    let mut lab = TelnetProtocolProfile::empty("Lab".to_owned());
    let own = ProfileChoice::Use(KeepaliveProfileId::random());
    lab.keepalive.keepalive = Some(own);
    save(&install, &lab);
    let older = OlderDefaults::write(&install);
    at_step_1(&install);

    let outcome = install.runner().run();

    assert_eq!(outcome.failure, None);
    assert_eq!(outcome.applied, vec![KIND_DEFAULTS_TO_PROFILES]);
    assert_eq!(outcome.sessions_rewritten, 0);
    assert!(outcome.snapshot.is_some(), "step 2 copies the files first");
    assert_eq!(
        install.session_text(v1),
        SSH_V1,
        "step 1 does not run again"
    );
    assert_eq!(install.applied(), STEPS.to_vec());
    older.assert_untouched();
    let ssh = stored::<SshProtocolProfile>(&install, ssh_default.id);
    assert_eq!(ssh.terminal.color_profile, Some(ProfileChoice::Off), "kept");
    assert_eq!(
        (ssh.terminal.highlight_profile, ssh.keepalive.keepalive),
        (
            Some(ProfileChoice::Use(older.highlight)),
            Some(ProfileChoice::Use(older.keepalive))
        )
    );
    assert_eq!(
        ssh.ssh.algorithms,
        Some(AlgorithmChoice::Profile(older.algorithms))
    );
    let named = stored::<SshProtocolProfile>(&install, named.id);
    assert_eq!(named.ssh.algorithms, Some(inline), "kept");
    assert_eq!(
        named.terminal.color_profile,
        Some(ProfileChoice::Use(older.color)),
        "a named profile gets the default too"
    );
    let lab = stored::<TelnetProtocolProfile>(&install, lab.id);
    assert_eq!(lab.keepalive.keepalive, Some(own), "kept");
    let sftp = install
        .default_of::<SftpProtocolProfile>()
        .expect("a default");
    assert_eq!(
        (sftp.keepalive.keepalive, sftp.ssh.algorithms),
        (
            Some(ProfileChoice::Use(older.keepalive)),
            Some(AlgorithmChoice::Profile(older.algorithms))
        )
    );

    let files = || {
        let mut found = Vec::new();
        collect_files(&install.data().join("profiles"), Path::new(""), &mut found).expect("list");
        found
            .into_iter()
            .map(|(path, _)| (fs::read(&path).expect("read"), path))
            .collect::<Vec<_>>()
    };
    let before = files();
    assert_eq!(install.runner().run(), MigrationOutcome::default());
    assert_eq!(files(), before, "a second run changes nothing");
}

#[test]
fn a_session_on_a_named_profile_gets_the_same_default_profiles_after_step_2() {
    let install = Install::new();
    let named = SshProtocolProfile::empty("Named".to_owned());
    save(&install, &named);
    let older = OlderDefaults::write(&install);
    let on_default = install.write_session(SSH_V1);
    let on_named = install.write_session(
        &SSH_V1
            .replace(
                "11111111-0000-4000-8000-000000000001",
                "11111111-0000-4000-8000-000000000003",
            )
            .replace(
                "schema_version = 1\n",
                &format!(
                    "schema_version = 1\nprotocol_profile = \"{}\"\n",
                    named.id.0
                ),
            ),
    );

    install.runner().run();

    let set = install.profile_set();
    let units = |id| {
        let session = install.stored(id);
        let resolved = set.resolve(&session);
        let terminal = resolved.terminal.expect("terminal").settings;
        (
            terminal.color_profile,
            terminal.highlight_profile,
            resolved.keepalive.expect("keepalive").settings.keepalive,
            resolved.ssh.expect("ssh").settings.algorithms,
        )
    };
    let wanted = (
        ProfileChoice::Use(older.color),
        ProfileChoice::Use(older.highlight),
        ProfileChoice::Use(older.keepalive),
        Some(AlgorithmChoice::Profile(older.algorithms)),
    );
    assert_eq!(units(on_default), wanted);
    assert_eq!(units(on_named), wanted);
}

#[test]
fn a_default_whose_profile_is_gone_is_left_out() {
    let install = Install::new();
    install.runner().run();
    let file = install.data().join("profiles").join("defaults.toml");
    let gone = ColorProfileId::random();
    fs::write(
        &file,
        format!("color = \"{}\"\nschema_version = 1\n", gone.0),
    )
    .expect("defaults");
    at_step_1(&install);

    let outcome = install.runner().run();

    assert_eq!(outcome.failure, None);
    assert_eq!(outcome.applied, vec![KIND_DEFAULTS_TO_PROFILES]);
    assert_eq!(outcome.profiles_filled, 0);
    let ssh = install
        .default_of::<SshProtocolProfile>()
        .expect("a default");
    assert_eq!(ssh.terminal.color_profile, None);
}

#[test]
fn a_new_install_has_nothing_to_fold_and_no_snapshot() {
    let install = Install::new();

    let outcome = install.runner().run();

    assert_eq!(outcome.failure, None);
    assert_eq!(outcome.applied, STEPS.to_vec());
    assert_eq!((outcome.snapshot, outcome.profiles_filled), (None, 0));
    assert!(install.snapshots().is_empty());
}
