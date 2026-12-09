use std::time::Duration;

use tempfile::TempDir;

use super::*;
use crate::button_bar::BarAssignments;
use crate::model::{
    ButtonBar, ButtonBarId, ColorProfile, FolderId, HighlightProfile, HighlightProfileId,
    KeepaliveProfile, KeyMappingProfile, ProfileChoice, ProfileProtocol, ProtocolConfig, Session,
    SessionId, SshAuthMethod, SshConfigProfile, SshConfigProfileId, SshProtocolProfile,
    SshSessionConfig, TelnetSessionConfig, TerminalSettings,
};
use crate::storage::{SingletonStore, TypedStore};

fn session(name: &str, protocol: ProtocolConfig, terminal: TerminalSettings) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.to_owned(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol,
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal,
        order: None,
    }
}

fn ssh_session(name: &str, profile: Option<SshConfigProfileId>) -> Session {
    session(
        name,
        ProtocolConfig::Ssh(SshSessionConfig {
            host: "h".to_owned(),
            port: Some(22),
            auth_method: Some(SshAuthMethod::Agent),
            algorithm_profile: profile,
            ..Default::default()
        }),
        TerminalSettings::default(),
    )
}

fn terminal_session(name: &str, terminal: TerminalSettings) -> Session {
    Session {
        terminal,
        ..ssh_session(name, None)
    }
}

/// A data directory with the sessions store next to the profile stores.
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

    fn profiles<P: ProfileKind>(&self) -> Profiles<P> {
        Profiles::open(self.dir.path()).expect("open")
    }

    fn save(&self, session: &Session) {
        self.sessions.save(session).expect("save session");
    }

    fn session(&self, session: &Session) -> Session {
        self.sessions.load(session.id).expect("load").into_value()
    }

    fn assignments(&self) -> SingletonStore<BarAssignments> {
        SingletonStore::open(self.dir.path(), BarAssignments::FILE_NAME, 1).expect("open")
    }
}

fn add<P: ProfileKind>(profiles: &Profiles<P>, name: &str) -> P {
    let profile = P::blank(name.to_owned());
    profiles.store.save(&profile).expect("save");
    profile
}

fn names<P: ProfileKind>(store: &ProfileStore<P>) -> Vec<String> {
    store
        .list()
        .expect("list")
        .into_iter()
        .map(|entry| entry.name)
        .collect()
}

#[test]
fn the_list_is_sorted_by_name_ignoring_case() {
    let data = Data::new();
    let ssh = data.profiles::<SshConfigProfile>();
    for name in ["beta", "Alpha", "gamma"] {
        add(&ssh, name);
    }

    assert_eq!(names(&ssh.store), ["Alpha", "beta", "gamma"]);
}

#[test]
fn a_profile_no_session_uses_is_deleted_without_reassigning() {
    let data = Data::new();
    let ssh = data.profiles::<SshConfigProfile>();
    let doomed = add(&ssh, "doomed");
    data.save(&ssh_session("unrelated", None));

    let outcome = ssh.store.delete(doomed.id, None).expect("delete");

    assert_eq!(outcome, DeleteOutcome::default());
    assert!(names(&ssh.store).is_empty());
}

#[test]
fn an_ssh_profile_a_session_uses_needs_a_replacement_and_stays_when_refused() {
    let data = Data::new();
    let ssh = data.profiles::<SshConfigProfile>();
    let used = add(&ssh, "used");
    let user = ssh_session("core-sw", Some(used.id));
    data.save(&user);

    let refused = ssh.store.delete(used.id, None);

    assert_eq!(
        refused,
        Err(DeleteError::Referenced(vec![Referrer::session(
            user.id,
            "core-sw".to_owned()
        )]))
    );
    assert!(
        ssh.store.load(used.id).is_ok(),
        "the profile is still there"
    );
}

#[test]
fn deleting_with_a_replacement_repoints_the_sessions_and_counts_them() {
    let data = Data::new();
    let ssh = data.profiles::<SshConfigProfile>();
    let used = add(&ssh, "used");
    let other = add(&ssh, "other");
    let first = ssh_session("a", Some(used.id));
    let second = ssh_session("b", Some(used.id));
    let unrelated = ssh_session("c", Some(other.id));
    for each in [&first, &second, &unrelated] {
        data.save(each);
    }

    let outcome = ssh
        .store
        .delete(used.id, Some(Some(other.id)))
        .expect("delete");

    assert_eq!(outcome.reassigned, 2);
    for each in [&first, &second] {
        assert_eq!(
            SshConfigProfile::referenced_by(&data.session(each)),
            Some(other.id)
        );
    }
    assert!(ssh.store.load(used.id).is_err());
}

#[test]
fn use_default_is_a_valid_replacement() {
    let data = Data::new();
    let ssh = data.profiles::<SshConfigProfile>();
    let used = add(&ssh, "used");
    let user = ssh_session("core-sw", Some(used.id));
    data.save(&user);

    ssh.store.delete(used.id, Some(None)).expect("delete");

    assert_eq!(SshConfigProfile::referenced_by(&data.session(&user)), None);
}

#[test]
fn a_replacement_that_is_missing_or_the_deleted_profile_is_refused() {
    let data = Data::new();
    let ssh = data.profiles::<SshConfigProfile>();
    let used = add(&ssh, "used");
    let user = ssh_session("core-sw", Some(used.id));
    data.save(&user);

    for bad in [used.id, SshConfigProfileId::random()] {
        assert_eq!(
            ssh.store.delete(used.id, Some(Some(bad))),
            Err(DeleteError::ReplacementInvalid)
        );
    }
    assert!(ssh.store.load(used.id).is_ok());
    assert_eq!(
        SshConfigProfile::referenced_by(&data.session(&user)),
        Some(used.id),
        "a refused delete leaves the session alone"
    );
}

#[test]
fn an_unreadable_session_file_blocks_the_delete() {
    let data = Data::new();
    let ssh = data.profiles::<SshConfigProfile>();
    let doomed = add(&ssh, "doomed");
    let path = data
        .sessions
        .dir()
        .join(format!("{}.toml", SessionId::random().0));
    std::fs::write(path, "not toml at all {{{").expect("write");

    assert_eq!(
        ssh.store.delete(doomed.id, None),
        Err(DeleteError::SessionsUnreadable)
    );
    assert!(ssh.store.load(doomed.id).is_ok());
}

#[test]
fn an_unreadable_protocol_profile_file_blocks_the_delete() {
    let data = Data::new();
    let colors = data.profiles::<ColorProfile>();
    let doomed = add(&colors, "doomed");
    let protocols = TypedStore::<SshProtocolProfile>::open(data.dir.path(), 1).expect("open");
    let path = protocols
        .dir()
        .join(format!("{}.toml", SessionId::random().0));
    std::fs::write(path, "not toml at all {{{").expect("write");

    assert!(matches!(
        colors.store.delete(doomed.id, None),
        Err(DeleteError::Failed(_))
    ));
    assert!(colors.store.load(doomed.id).is_ok());
}

#[test]
fn a_color_profile_is_guarded_over_the_terminal_settings_only() {
    let data = Data::new();
    let colors = data.profiles::<ColorProfile>();
    let used = add(&colors, "used");
    let other = add(&colors, "other");
    data.save(&ssh_session("unrelated", None));
    let user = terminal_session(
        "core-sw",
        TerminalSettings {
            color_profile: Some(ProfileChoice::Use(used.id)),
            highlight_profile: Some(ProfileChoice::Use(HighlightProfileId::random())),
            ..TerminalSettings::default()
        },
    );
    data.save(&user);

    assert!(matches!(
        colors.store.delete(used.id, None),
        Err(DeleteError::Referenced(_))
    ));
    let outcome = colors.store.delete(used.id, Some(None)).expect("delete");

    assert_eq!(outcome.reassigned, 1);
    let stored = data.session(&user);
    assert_eq!(stored.terminal.color_profile, None);
    assert_eq!(
        stored.terminal.highlight_profile, user.terminal.highlight_profile,
        "the other terminal choices stay"
    );
    assert!(colors.store.load(used.id).is_err());
    assert!(colors.store.load(other.id).is_ok());
}

#[test]
fn highlight_and_keepalive_profiles_are_guarded_over_the_terminal_settings() {
    let data = Data::new();
    let highlights = data.profiles::<HighlightProfile>();
    let keepalives = data.profiles::<KeepaliveProfile>();
    let highlight = add(&highlights, "errors");
    let keepalive = add(&keepalives, "quiet");
    let user = terminal_session(
        "core-sw",
        TerminalSettings {
            highlight_profile: Some(ProfileChoice::Use(highlight.id)),
            keepalive_profile: Some(ProfileChoice::Use(keepalive.id)),
            ..TerminalSettings::default()
        },
    );
    data.save(&user);

    assert!(matches!(
        highlights.store.delete(highlight.id, None),
        Err(DeleteError::Referenced(_))
    ));
    assert!(matches!(
        keepalives.store.delete(keepalive.id, None),
        Err(DeleteError::Referenced(_))
    ));
    highlights
        .store
        .delete(highlight.id, Some(None))
        .expect("delete");
    keepalives
        .store
        .delete(keepalive.id, Some(None))
        .expect("delete");

    assert_eq!(data.session(&user).terminal, TerminalSettings::default());
}

#[test]
fn a_key_mapping_a_session_uses_is_guarded_and_moved_on_delete() {
    let data = Data::new();
    let mut mappings = data.profiles::<KeyMappingProfile>();
    let used = add(&mappings, "used");
    let other = add(&mappings, "other");
    let user = terminal_session(
        "router",
        TerminalSettings {
            key_mapping_profile: Some(ProfileChoice::Use(used.id)),
            ..TerminalSettings::default()
        },
    );
    data.save(&user);

    assert!(matches!(
        mappings.store.delete(used.id, None),
        Err(DeleteError::Referenced(_))
    ));
    mappings
        .delete(used.id, Some(Some(other.id)))
        .expect("move");
    assert_eq!(
        data.session(&user).terminal.key_mapping_profile,
        Some(ProfileChoice::Use(other.id))
    );
    mappings.delete(other.id, Some(None)).expect("unset");
    assert_eq!(data.session(&user).terminal.key_mapping_profile, None);
}

#[test]
fn a_bar_is_used_by_the_sessions_that_override_to_it_and_reassigned_there() {
    let data = Data::new();
    let bars = data.profiles::<ButtonBar>();
    let used = add(&bars, "used");
    let other = add(&bars, "other");
    let (first, second) = (ssh_session("a", None), ssh_session("b", None));
    data.save(&first);
    data.save(&second);
    let ghost = SessionId::random();
    data.assignments()
        .update(|_| {
            let mut assignments = BarAssignments::new();
            assignments.set_override(first.id, used.id);
            assignments.set_override(second.id, other.id);
            assignments.set_override(ghost, used.id);
            Ok::<_, DeleteError>((assignments, ()))
        })
        .expect("assignments");

    let users = bars.store.referrers(used.id).expect("users");
    assert_eq!(
        users,
        [Referrer::session(first.id, "a".to_owned())],
        "a session that no longer exists is not a user"
    );
    assert!(matches!(
        bars.store.delete(used.id, None),
        Err(DeleteError::Referenced(_))
    ));
    let outcome = bars
        .store
        .delete(used.id, Some(Some(other.id)))
        .expect("delete");

    assert_eq!(outcome.reassigned, 2, "the stale override is moved as well");
    let stored = data.assignments().load().expect("load").into_value();
    assert_eq!(stored.bar_for(Some(first.id)), Some(other.id));
    assert_eq!(stored.bar_for(Some(ghost)), Some(other.id));
}

#[test]
fn deleting_a_bar_with_use_default_drops_its_overrides() {
    let data = Data::new();
    let bars = data.profiles::<ButtonBar>();
    let used = add(&bars, "used");
    let user = ssh_session("a", None);
    data.save(&user);
    data.assignments()
        .update(|_| {
            let mut assignments = BarAssignments::new();
            assignments.set_override(user.id, used.id);
            Ok::<_, DeleteError>((assignments, ()))
        })
        .expect("assignments");

    bars.store.delete(used.id, Some(None)).expect("delete");

    let stored = data.assignments().load().expect("load").into_value();
    assert!(!stored.has_override(user.id));
}

#[test]
fn the_usage_dry_run_changes_nothing() {
    let data = Data::new();
    let ssh = data.profiles::<SshConfigProfile>();
    let used = add(&ssh, "used");
    let user = ssh_session("core-sw", Some(used.id));
    data.save(&user);
    let before = std::fs::read(data.sessions.dir().join(format!("{}.toml", user.id.0)))
        .expect("session file");

    let users = ssh.store.referrers(used.id).expect("usage");

    assert_eq!(users.len(), 1);
    let after = std::fs::read(data.sessions.dir().join(format!("{}.toml", user.id.0)))
        .expect("session file");
    assert_eq!(before, after);
    assert!(ssh.store.load(used.id).is_ok());
}

#[test]
fn deleting_the_default_profile_clears_the_default() {
    let data = Data::new();
    let mut ssh = data.profiles::<SshProtocolProfile>();
    let default = add(&ssh, "default");
    let other = add(&ssh, "other");
    ssh.set_default(Some(default.id)).expect("set");

    let outcome = ssh.delete(default.id, None).expect("delete");

    assert_eq!(outcome.default, DefaultChange::Cleared);
    assert_eq!(
        data.profiles::<SshProtocolProfile>().default_id(),
        None,
        "the file is cleared too"
    );
    assert!(ssh.store.load(other.id).is_ok());
}

#[test]
fn deleting_another_profile_keeps_the_default() {
    let data = Data::new();
    let mut ssh = data.profiles::<SshProtocolProfile>();
    let default = add(&ssh, "default");
    let other = add(&ssh, "other");
    ssh.set_default(Some(default.id)).expect("set");

    let outcome = ssh.delete(other.id, None).expect("delete");

    assert_eq!(outcome.default, DefaultChange::Kept);
    assert_eq!(ssh.default_id(), Some(default.id));
}

#[test]
fn the_color_highlight_keepalive_and_algorithm_profiles_have_no_default_of_their_own() {
    fn none_of_its_own<P: ProfileKind>(data: &Data) {
        let mut profiles = data.profiles::<P>();
        let profile = add(&profiles, "only");

        assert!(!Profiles::<P>::KEEPS_DEFAULT);
        assert!(profiles.set_default(Some(profile.id())).is_err());
        assert_eq!(profiles.default_id(), None);
        assert!(!P::DEFAULT_IN.is_empty());
        let outcome = profiles.delete(profile.id(), None).expect("delete");
        assert_eq!(outcome.default, DefaultChange::Kept);
    }
    let data = Data::new();
    none_of_its_own::<ColorProfile>(&data);
    none_of_its_own::<HighlightProfile>(&data);
    none_of_its_own::<KeepaliveProfile>(&data);
    none_of_its_own::<SshConfigProfile>(&data);
    none_of_its_own::<KeyMappingProfile>(&data);
    const { assert!(Profiles::<ButtonBar>::KEEPS_DEFAULT) };
    const { assert!(Profiles::<SshProtocolProfile>::KEEPS_DEFAULT) };
    assert!(ButtonBar::DEFAULT_IN.is_empty());
    assert!(
        !data
            .dir
            .path()
            .join("profiles")
            .join("defaults.toml")
            .exists(),
        "nothing writes the file of older builds"
    );
}

#[test]
fn the_default_of_a_kind_is_in_the_protocols_whose_profiles_have_its_unit() {
    fn protocols(has_unit: fn(&dyn crate::model::ProtocolProfile) -> bool) -> Vec<ProfileProtocol> {
        ProfileProtocol::ALL
            .into_iter()
            .filter(|protocol| has_unit(&*builtin_of(*protocol)))
            .collect()
    }
    fn builtin_of(protocol: ProfileProtocol) -> Box<dyn crate::model::ProtocolProfile> {
        use crate::model::{
            FtpProtocolProfile, LocalShellProtocolProfile, RdpProtocolProfile, ScpProtocolProfile,
            SerialProtocolProfile, SftpProtocolProfile, TelnetProtocolProfile, VncProtocolProfile,
        };
        match protocol {
            ProfileProtocol::Ssh => Box::new(SshProtocolProfile::builtin_profile()),
            ProfileProtocol::Sftp => Box::new(SftpProtocolProfile::builtin_profile()),
            ProfileProtocol::Scp => Box::new(ScpProtocolProfile::builtin_profile()),
            ProfileProtocol::Telnet => Box::new(TelnetProtocolProfile::builtin_profile()),
            ProfileProtocol::Serial => Box::new(SerialProtocolProfile::builtin_profile()),
            ProfileProtocol::Rdp => Box::new(RdpProtocolProfile::builtin_profile()),
            ProfileProtocol::Vnc => Box::new(VncProtocolProfile::builtin_profile()),
            ProfileProtocol::Ftp => Box::new(FtpProtocolProfile::builtin_profile()),
            ProfileProtocol::LocalShell => Box::new(LocalShellProtocolProfile::builtin_profile()),
        }
    }

    let terminal = protocols(|profile| profile.terminal().is_some());
    assert_eq!(ColorProfile::DEFAULT_IN, terminal.as_slice());
    assert_eq!(HighlightProfile::DEFAULT_IN, terminal.as_slice());
    assert_eq!(KeyMappingProfile::DEFAULT_IN, terminal.as_slice());
    assert_eq!(
        KeepaliveProfile::DEFAULT_IN,
        protocols(|profile| profile.keepalive().is_some()).as_slice()
    );
    assert_eq!(
        SshConfigProfile::DEFAULT_IN,
        protocols(|profile| profile.ssh().is_some()).as_slice()
    );
}

#[test]
fn deleting_the_default_bar_clears_it_and_keeps_the_overrides_of_others() {
    let data = Data::new();
    let mut bars = data.profiles::<ButtonBar>();
    let default = add(&bars, "default");
    let other = add(&bars, "other");
    let user = ssh_session("a", None);
    data.save(&user);
    bars.set_default(Some(default.id)).expect("set");
    data.assignments()
        .update(|stored| {
            let mut assignments = stored
                .map(crate::storage::Loaded::into_value)
                .unwrap_or_default();
            assignments.set_override(user.id, other.id);
            Ok::<_, DeleteError>((assignments, ()))
        })
        .expect("assignments");

    let outcome = bars.delete(default.id, None).expect("delete");

    assert_eq!(outcome.default, DefaultChange::Cleared);
    let stored = data.assignments().load().expect("load").into_value();
    assert_eq!(stored.default_bar, None);
    assert_eq!(stored.bar_for(Some(user.id)), Some(other.id));
}

#[test]
fn a_refused_delete_leaves_the_default_alone() {
    let data = Data::new();
    let mut ssh = data.profiles::<SshProtocolProfile>();
    let used = add(&ssh, "used");
    let mut user = ssh_session("core-sw", None);
    user.protocol_profile = Some(used.id);
    data.save(&user);
    ssh.set_default(Some(used.id)).expect("set");

    assert!(matches!(
        ssh.delete(used.id, None),
        Err(DeleteError::Referenced(_))
    ));

    assert_eq!(ssh.default_id(), Some(used.id));
}

#[test]
fn reassigning_a_terminal_profile_reports_whether_it_changed() {
    let mut session = ssh_session("s", None);
    let id = crate::model::ColorProfileId::random();

    assert!(ColorProfile::reassign(&mut session, Some(id)));
    assert!(!ColorProfile::reassign(&mut session, Some(id)), "no-op");
    assert_eq!(ColorProfile::referenced_by(&session), Some(id));
    assert_eq!(HighlightProfile::referenced_by(&session), None);
}

#[test]
fn reassigning_an_ssh_profile_leaves_other_protocols_alone() {
    let mut session = ssh_session("s", None);
    let id = SshConfigProfileId::random();
    assert!(SshConfigProfile::reassign(&mut session, Some(id)));
    assert!(!SshConfigProfile::reassign(&mut session, Some(id)), "no-op");
    assert_eq!(SshConfigProfile::referenced_by(&session), Some(id));

    let mut telnet = session_of_other_protocol();
    assert!(!SshConfigProfile::reassign(&mut telnet, Some(id)));
    assert_eq!(SshConfigProfile::referenced_by(&telnet), None);
}

fn session_of_other_protocol() -> Session {
    session(
        "t",
        ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "h".to_owned(),
            port: Some(23),
            terminal_type: Some("xterm".to_owned()),
            credential: None,
            proxy: None,
            allow_cleartext_credential: None,
        }),
        TerminalSettings::default(),
    )
}

fn entries(
    list: &[(&str, crate::model::ColorProfileId)],
) -> Vec<ProfileEntry<crate::model::ColorProfileId>> {
    list.iter()
        .map(|(name, id)| ProfileEntry {
            id: *id,
            name: (*name).to_owned(),
            builtin: false,
            managed: false,
        })
        .collect()
}

#[test]
fn names_must_be_filled_short_and_unique_ignoring_case() {
    let (mine, theirs) = (
        crate::model::ColorProfileId::random(),
        crate::model::ColorProfileId::random(),
    );
    let listed = entries(&[("Mine", mine), ("Theirs", theirs)]);

    assert_eq!(check_name("  ", mine, &listed), Err(NameProblem::Empty));
    assert_eq!(
        check_name(&"x".repeat(MAX_NAME_CHARS + 1), mine, &listed),
        Err(NameProblem::TooLong)
    );
    assert_eq!(
        check_name(&"x".repeat(MAX_NAME_CHARS), mine, &listed),
        Ok(())
    );
    assert_eq!(
        check_name(" tHEIRS ", mine, &listed),
        Err(NameProblem::Taken)
    );
    assert_eq!(check_name("mine", mine, &listed), Ok(()), "its own name");
}

#[test]
fn save_validated_refuses_a_taken_name_and_an_invalid_profile_and_writes_nothing() {
    let data = Data::new();
    let keepalives = data.profiles::<KeepaliveProfile>();
    add(&keepalives, "Quiet");
    let taken = KeepaliveProfile::blank("quiet".to_owned());
    let invalid = KeepaliveProfile::blank("Loud".to_owned());
    let veto = |_: &KeepaliveProfile| Err(vec!["no".to_owned()]);
    struct Veto<F>(F);
    impl<F: Fn(&KeepaliveProfile) -> Result<(), Vec<String>>> ProfileValidator<KeepaliveProfile>
        for Veto<F>
    {
        fn validate(&self, profile: &KeepaliveProfile) -> Result<(), Vec<String>> {
            (self.0)(profile)
        }
    }

    assert_eq!(
        keepalives.store.save_validated(&taken, &AcceptAll),
        Err(SaveError::Name(NameProblem::Taken))
    );
    assert_eq!(
        keepalives.store.save_validated(&invalid, &Veto(veto)),
        Err(SaveError::Invalid(vec!["no".to_owned()]))
    );
    assert_eq!(names(&keepalives.store), ["Network Gear", "Quiet"]);
}

#[test]
fn save_validated_writes_a_valid_profile_and_an_edit_of_a_stored_one() {
    let data = Data::new();
    let keepalives = data.profiles::<KeepaliveProfile>();
    let mut profile = KeepaliveProfile::blank("Quiet".to_owned());

    keepalives
        .store
        .save_validated(&profile, &AcceptAll)
        .expect("new");
    profile.tcp_keepalive = Some(Duration::from_secs(30));
    keepalives
        .store
        .save_validated(&profile, &AcceptAll)
        .expect("edit under its own name");

    assert_eq!(names(&keepalives.store), ["Network Gear", "Quiet"]);
    assert_eq!(
        keepalives
            .store
            .load(profile.id)
            .expect("load")
            .tcp_keepalive,
        Some(Duration::from_secs(30))
    );
}

#[test]
fn the_default_of_a_bar_round_trips_through_the_assignments() {
    let data = Data::new();
    let mut bars = data.profiles::<ButtonBar>();
    let id = ButtonBarId::random();

    assert_eq!(bars.default_id(), None);
    bars.set_default(Some(id)).expect("set");

    assert_eq!(data.profiles::<ButtonBar>().default_id(), Some(id));
}

fn common() -> HighlightProfile {
    builtin::all()[0].profile.clone()
}

/// Every file under `root` with its bytes, to tell a refused write from none.
fn snapshot(root: &std::path::Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let bytes = std::fs::read(&path).expect("read");
                found.push((path, bytes));
            }
        }
    }
    found.sort();
    found
}

#[test]
fn the_list_holds_the_builtins_next_to_user_profiles_sorted_by_name() {
    let data = Data::new();
    let highlights = data.profiles::<HighlightProfile>();
    let builtins = HighlightProfile::builtins();
    let first = add(&highlights, "aaa");
    let same = add(&highlights, &builtins[0].name.to_uppercase());

    let list = highlights.store.list().expect("list");

    assert_eq!(list.len(), builtins.len() + 2);
    assert_eq!(list[0].id, first.id);
    assert!(!list[0].builtin);
    for builtin in &builtins {
        let entry = list.iter().find(|e| e.id == builtin.id).expect("listed");
        assert!(entry.builtin);
        assert_eq!(entry.name, builtin.name);
    }
    let lowered: Vec<String> = list.iter().map(|e| e.name.to_lowercase()).collect();
    assert!(lowered.is_sorted());
    let at = |id| list.iter().position(|e| e.id == id).expect("listed");
    assert!(at(same.id) < at(builtins[0].id), "the user profile first");
}

#[test]
fn a_builtin_loads_by_id_and_an_unknown_id_is_not_found() {
    let data = Data::new();
    let highlights = data.profiles::<HighlightProfile>();

    assert_eq!(highlights.store.load(common().id).expect("load"), common());
    assert!(matches!(
        highlights.store.load(HighlightProfileId::random()),
        Err(crate::storage::LoadError::NotFound(_))
    ));
}

#[test]
fn saving_or_deleting_a_builtin_is_refused_and_writes_nothing() {
    let data = Data::new();
    let mut highlights = data.profiles::<HighlightProfile>();
    add(&highlights, "mine");
    let before = snapshot(data.dir.path());

    let mut edited = common();
    edited.name = "Renamed".to_owned();
    assert_eq!(
        highlights.store.save_validated(&edited, &AcceptAll),
        Err(SaveError::BuiltIn)
    );
    assert_eq!(
        highlights.store.delete(common().id, None),
        Err(DeleteError::BuiltIn)
    );
    assert_eq!(
        highlights.delete(common().id, None),
        Err(DeleteError::BuiltIn)
    );

    assert_eq!(snapshot(data.dir.path()), before);
}

/// A raw save of the built-in `P` is refused, and a file a hand put under its id is neither
/// loaded nor listed.
fn builtin_cannot_be_shadowed<P: ProfileKind + Clone + PartialEq + std::fmt::Debug>(builtin: &P) {
    let data = Data::new();
    let profiles = data.profiles::<P>();
    let before = snapshot(data.dir.path());
    assert!(matches!(
        profiles.store.save(builtin),
        Err(crate::storage::StoreError::BuiltIn)
    ));
    assert_eq!(snapshot(data.dir.path()), before, "nothing written");

    let mut shadow = builtin.clone();
    shadow.set_name("Shadow".to_owned());
    TypedStore::<P>::open(data.dir.path(), 1)
        .expect("open")
        .save(&shadow)
        .expect("a file put there by hand");

    assert_eq!(profiles.store.load(builtin.id()).expect("load"), *builtin);
    let entries = profiles.store.list().expect("list");
    let own: Vec<_> = entries
        .iter()
        .filter(|entry| entry.id == builtin.id())
        .collect();
    assert_eq!(own.len(), 1, "{entries:?}");
    assert!(own[0].builtin && own[0].name == builtin.name());
}

#[test]
fn a_raw_save_of_a_builtin_is_refused_and_a_stray_file_with_its_id_changes_nothing() {
    builtin_cannot_be_shadowed(&common());
    builtin_cannot_be_shadowed(&SshProtocolProfile::builtin_profile());
    builtin_cannot_be_shadowed(&KeepaliveProfile::builtins().remove(0));
    for builtin in KeyMappingProfile::builtins() {
        builtin_cannot_be_shadowed(&builtin);
    }
}

#[test]
fn key_mappings_list_both_builtins_refuse_their_save_and_store_a_copy() {
    let data = Data::new();
    let profiles = data.profiles::<KeyMappingProfile>();
    let builtins = KeyMappingProfile::builtins();
    assert_eq!(builtins.len(), 2);

    for builtin in &builtins {
        assert_eq!(
            profiles
                .store
                .save_validated(builtin, &validate::KeyMappingValidator),
            Err(SaveError::BuiltIn)
        );
    }

    let gear = builtins
        .iter()
        .find(|profile| profile.name == "Network Gear")
        .expect("network gear");
    let copy = gear.duplicate("My gear".to_owned());
    assert_ne!(copy.id, gear.id);
    assert_eq!(copy.bindings, gear.bindings);
    profiles
        .store
        .save_validated(&copy, &validate::KeyMappingValidator)
        .expect("a copy is a user profile");

    let entries = profiles.store.list().expect("list");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries.iter().filter(|entry| entry.builtin).count(), 2);
    assert_eq!(profiles.store.load(copy.id).expect("load"), copy);
}

#[test]
fn a_user_profile_may_reuse_a_builtin_name_but_not_another_user_name() {
    let data = Data::new();
    let highlights = data.profiles::<HighlightProfile>();
    let reuse = HighlightProfile::blank(common().name.to_uppercase());
    highlights
        .store
        .save_validated(&reuse, &AcceptAll)
        .expect("builtin names do not count");
    let second = HighlightProfile::blank(common().name);

    assert_eq!(
        highlights.store.save_validated(&second, &AcceptAll),
        Err(SaveError::Name(NameProblem::Taken))
    );
}

#[test]
fn a_builtin_can_be_the_default_and_outlives_unrelated_deletes() {
    let data = Data::new();
    let mut ssh = data.profiles::<SshProtocolProfile>();
    let other = add(&ssh, "other");
    let builtin = ProfileProtocol::Ssh.builtin_id();
    ssh.set_default(Some(builtin)).expect("set");

    assert_eq!(
        data.profiles::<SshProtocolProfile>().default_id(),
        Some(builtin)
    );
    let outcome = ssh.delete(other.id, None).expect("delete");
    assert_eq!(outcome.default, DefaultChange::Kept);
    assert_eq!(ssh.default_id(), Some(builtin));
    assert_eq!(ssh.delete(builtin, None), Err(DeleteError::BuiltIn));
    assert_eq!(
        data.profiles::<SshProtocolProfile>().default_id(),
        Some(builtin)
    );
}

#[test]
fn a_builtin_is_a_valid_replacement_and_its_users_are_listed() {
    let data = Data::new();
    let highlights = data.profiles::<HighlightProfile>();
    let used = add(&highlights, "used");
    let on_user = terminal_session(
        "a",
        TerminalSettings {
            highlight_profile: Some(ProfileChoice::Use(used.id)),
            ..TerminalSettings::default()
        },
    );
    let on_builtin = terminal_session(
        "b",
        TerminalSettings {
            highlight_profile: Some(ProfileChoice::Use(common().id)),
            ..TerminalSettings::default()
        },
    );
    data.save(&on_user);
    data.save(&on_builtin);

    let outcome = highlights
        .store
        .delete(used.id, Some(Some(common().id)))
        .expect("delete");

    assert_eq!(outcome.reassigned, 1);
    assert_eq!(
        HighlightProfile::referenced_by(&data.session(&on_user)),
        Some(common().id)
    );
    let users = highlights.store.referrers(common().id).expect("referrers");
    assert_eq!(users.len(), 2);
}

#[test]
fn the_kinds_without_builtins_list_none() {
    let data = Data::new();
    let colors = data.profiles::<ColorProfile>();
    let keepalives = data.profiles::<KeepaliveProfile>();
    let ssh = data.profiles::<SshConfigProfile>();
    let bars = data.profiles::<ButtonBar>();
    add(&colors, "c");
    add(&keepalives, "k");
    add(&ssh, "s");
    add(&bars, "b");

    assert_eq!(names(&colors.store), ["c"]);
    assert_eq!(names(&keepalives.store), ["k", "Network Gear"]);
    assert_eq!(names(&ssh.store), ["s"]);
    assert_eq!(names(&bars.store), ["b"]);
    assert!(ColorProfile::builtins().is_empty());
    assert!(ButtonBar::builtins().is_empty());
    assert!(!ColorProfile::is_builtin(
        colors.store.list().unwrap()[0].id
    ));
}

#[test]
fn a_highlight_profile_is_duplicable_with_a_new_id_the_given_name_and_the_same_rules() {
    const { assert!(HighlightProfile::DUPLICABLE) };
    let original = common();

    let first = original.duplicate("X".to_owned());
    let second = original.duplicate("X".to_owned());

    assert_eq!(first.name, "X");
    assert_ne!(first.id, original.id);
    assert_ne!(first.id, second.id);
    assert!(!HighlightProfile::is_builtin(first.id));
    assert_eq!(first.rules, original.rules);
    assert!(!first.rules.is_empty());
    assert_eq!(first.schema_version, original.schema_version);
}

/// The admin policy's profiles: an SSH profile "Jump" that sets port 2200 and a Telnet one.
fn provided() -> (crate::settings::ProvidedProfiles, SshProtocolProfile) {
    let mut provided = crate::settings::ProvidedProfiles::default();
    for text in [
        "{ protocol = \"ssh\", id = \"0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01\", name = \"Jump\", endpoint = { port = 2200 } }",
        "{ protocol = \"telnet\", id = \"5d2f0c11-8c0a-4f55-8a43-7d6e3c2b1a00\", name = \"Lab\" }",
    ] {
        let (profile, _) = crate::settings::ProvidedProfile::from_text(text).expect("parses");
        provided.admit(profile).expect("admitted");
    }
    let ssh = provided.of::<SshProtocolProfile>().remove(0);
    (provided, ssh)
}

#[test]
fn provided_profiles_are_listed_managed_loaded_and_refuse_every_write() {
    let data = Data::new();
    let (provided, jump) = provided();
    let mut ssh = data
        .profiles::<SshProtocolProfile>()
        .with_provided(&provided);
    let mine = add(&ssh, "Mine");
    let before = snapshot(data.dir.path());

    let entries = ssh.store.list().expect("list");
    let managed: Vec<_> = entries.iter().filter(|entry| entry.managed).collect();
    assert_eq!(managed.len(), 1, "only the SSH one: {entries:?}");
    assert!(managed[0].id == jump.id && managed[0].name == "Jump" && !managed[0].builtin);
    assert_eq!(ssh.store.load(jump.id).expect("load"), jump);
    assert_eq!(ssh.store.read_only_reason(jump.id), Some(ReadOnly::Managed));
    assert_eq!(
        ssh.store
            .read_only_reason(ProfileProtocol::Ssh.builtin_id()),
        Some(ReadOnly::BuiltIn)
    );
    assert_eq!(ssh.store.read_only_reason(mine.id), None);

    let mut renamed = jump.clone();
    renamed.name = "Renamed".to_owned();
    assert_eq!(
        ssh.store.save_validated(&renamed, &AcceptAll),
        Err(SaveError::Managed)
    );
    assert!(matches!(
        ssh.store.save(&renamed),
        Err(crate::storage::StoreError::Managed)
    ));
    assert_eq!(ssh.delete(jump.id, None), Err(DeleteError::Managed));
    assert_eq!(snapshot(data.dir.path()), before, "nothing written");

    let copy = jump.duplicate("Jump copy".to_owned());
    assert_ne!(copy.id, jump.id);
    assert_eq!(copy.endpoint, jump.endpoint);
    ssh.store
        .save_validated(&copy, &AcceptAll)
        .expect("a copy is an ordinary profile");

    let same_name = SshProtocolProfile::empty("JUMP".to_owned());
    ssh.store
        .save_validated(&same_name, &AcceptAll)
        .expect("a managed name does not count");
    assert!(
        data.profiles::<SshProtocolProfile>()
            .store
            .list()
            .expect("list")
            .iter()
            .all(|entry| !entry.managed)
    );
}

#[test]
fn a_stored_file_with_a_provided_id_is_neither_listed_nor_loaded() {
    let data = Data::new();
    let (provided, jump) = provided();
    let mut shadow = jump.clone();
    shadow.name = "Imported".to_owned();
    shadow.endpoint.port = Some(9999);
    TypedStore::<SshProtocolProfile>::open(data.dir.path(), 1)
        .expect("open")
        .save(&shadow)
        .expect("a file an import or a hand put there");
    let ssh = data
        .profiles::<SshProtocolProfile>()
        .with_provided(&provided);

    assert_eq!(ssh.store.load(jump.id).expect("load"), jump);
    let own: Vec<_> = ssh
        .store
        .list()
        .expect("list")
        .into_iter()
        .filter(|entry| entry.id == jump.id)
        .collect();
    assert_eq!(own.len(), 1);
    assert!(own[0].managed && own[0].name == "Jump");
    let set = crate::profiles::ProtocolProfileSet::load_providing(
        data.dir.path(),
        &PolicyBaseline::default(),
        &provided,
    );
    assert_eq!(set.profile(jump.id).map(ProfileLayer::name), Some("Jump"));
}

#[test]
fn a_provided_profile_is_a_valid_default_and_delete_replacement() {
    let data = Data::new();
    let (provided, jump) = provided();
    let mut ssh = data
        .profiles::<SshProtocolProfile>()
        .with_provided(&provided);
    let doomed = add(&ssh, "Doomed");
    let mut user = ssh_session("s", None);
    user.protocol_profile = Some(doomed.id);
    data.save(&user);

    ssh.set_default(Some(jump.id)).expect("set");
    ssh.delete(doomed.id, Some(Some(jump.id)))
        .expect("the managed profile replaces it");

    assert_eq!(data.session(&user).protocol_profile, Some(jump.id));
    assert_eq!(ssh.default_id(), Some(jump.id));
}
