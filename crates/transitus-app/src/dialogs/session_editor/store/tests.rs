use transitus_core::model::{InlineCompression, SshConfigProfile};

use super::test_support::*;
use super::*;

#[test]
fn folder_paths_run_from_the_root_down_and_sort() {
    let lab = folder("Lab", None);
    let core = folder("Core", Some(lab.id));
    let cloud = folder("Cloud", None);
    let (_dir, store) = store_with(&[lab.clone(), core.clone(), cloud.clone()], &[]);

    let data = store.load_data(None, None).expect("load");

    let paths: Vec<&str> = data
        .context
        .folders
        .iter()
        .map(|f| f.path.as_str())
        .collect();
    assert_eq!(paths, ["/Cloud", "/Lab", "/Lab/Core"]);
}

#[test]
fn a_subtree_stays_directly_after_its_parent() {
    let lab = folder("Lab", None);
    let core = folder("Core", Some(lab.id));
    let lab2 = folder("Lab 2", None);
    let cloud = folder("Cloud", None);
    let (_dir, store) = store_with(&[lab, core, lab2, cloud], &[]);

    let data = store.load_data(None, None).expect("load");

    let paths: Vec<&str> = data
        .context
        .folders
        .iter()
        .map(|f| f.path.as_str())
        .collect();
    assert_eq!(paths, ["/Cloud", "/Lab", "/Lab/Core", "/Lab 2"]);
}

#[test]
fn folder_sort_ignores_case_in_names() {
    let lab = folder("lab", None);
    let core = folder("Core", Some(lab.id));
    let zed = folder("Zed", None);
    let mid = folder("Mid", None);
    let (_dir, store) = store_with(&[zed, core, mid, lab], &[]);

    let data = store.load_data(None, None).expect("load");

    let paths: Vec<&str> = data
        .context
        .folders
        .iter()
        .map(|f| f.path.as_str())
        .collect();
    assert_eq!(paths, ["/lab", "/lab/Core", "/Mid", "/Zed"]);
}

#[test]
fn a_parent_cycle_in_damaged_folders_does_not_hang() {
    let mut a = folder("A", None);
    let b = folder("B", Some(a.id));
    a.parent = Some(b.id);
    let (_dir, store) = store_with(&[a, b], &[]);

    let data = store.load_data(None, None).expect("load");

    assert_eq!(data.context.folders.len(), 2);
}

#[test]
fn loading_an_edit_returns_the_stored_session_and_a_gone_one_is_reported() {
    let lab = folder("Lab", None);
    let sw = ssh_session("sw", lab.id, "10.0.0.1");
    let (_dir, store) = store_with(&[lab], std::slice::from_ref(&sw));

    let data = store.load_data(Some(sw.id), None).expect("load");
    assert_eq!(data.session, Some(sw));

    let gone = store.load_data(Some(SessionId::random()), None);
    assert!(matches!(gone, Err(EditorError::Gone)));
}

#[test]
fn a_gone_session_is_reported_while_the_other_reads_succeed() {
    let lab = folder("Lab", None);
    let sw = ssh_session("sw", lab.id, "10.0.0.1");
    let (_dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));

    let gone = store.load_data(Some(SessionId::random()), Some(Vec::new()));
    assert!(matches!(gone, Err(EditorError::Gone)));

    let data = store.load_data(None, None).expect("load");
    assert_eq!(data.context.folders.len(), 1);
    assert_eq!(data.context.sessions.len(), 1);
}

#[test]
fn the_pickers_list_sessions_and_profiles_by_name() {
    let lab = folder("Lab", None);
    let bastion = ssh_session("bastion", lab.id, "b.example");
    let mut inner = ssh_session("inner", lab.id, "10.0.0.5");
    if let transitus_core::model::ProtocolConfig::Ssh(c) = &mut inner.protocol {
        c.proxy = Some(ProxyRef::Session(bastion.id).into());
    }
    let (_dir, store) = store_with(&[lab], &[bastion.clone(), inner.clone()]);
    let profile = SshConfigProfile {
        id: SshConfigProfileId::random(),
        name: "Modern".to_owned(),
        kex: Vec::new(),
        host_key_algorithms: Vec::new(),
        ciphers: Vec::new(),
        macs: Vec::new(),
        compression: SshConfigProfile::compression_for(false),
        allow_legacy: false,
        schema_version: SshConfigProfile::SCHEMA_VERSION,
    };
    save_ssh_profile(&store, &profile);

    let context = store.load_data(None, None).expect("load").context;

    let names: Vec<&str> = context.sessions.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["bastion", "inner"]);
    assert_eq!(context.sessions[1].host, "10.0.0.5");
    assert_eq!(context.ssh_profiles.len(), 1);
    assert_eq!(context.ssh_profiles[0].name, "Modern");
}

fn info(name: &str, host: &str) -> SessionInfo {
    SessionInfo::new(SessionId::random(), name, host, None)
}

#[test]
fn a_session_info_matches_its_name_or_host_ignoring_case() {
    let info = SessionInfo::new(SessionId::random(), "Core-SW", "LAB.Example", None);

    assert!(info.matches("core"));
    assert!(info.matches("lab.ex"));
    assert!(!info.matches("zzz"));
}

#[test]
fn an_index_replaces_reading_the_session_files() {
    let lab = folder("Lab", None);
    let on_disk = ssh_session("only-on-disk", lab.id, "disk.example");
    let (_dir, store) = store_with(&[lab], std::slice::from_ref(&on_disk));
    let (zulu, alpha) = (info("Zulu", "z.example"), info("alpha", "a.example"));

    let context = store
        .load_data(None, Some(vec![zulu.clone(), alpha.clone()]))
        .expect("load")
        .context;

    assert_eq!(context.sessions, [alpha, zulu], "the index, sorted by name");
    assert!(!context.has_session(on_disk.id), "no session file was read");
}

#[test]
fn an_index_still_reads_the_edited_session_and_the_other_pickers_from_the_store() {
    let lab = folder("Lab", None);
    let sw = ssh_session("sw", lab.id, "10.0.0.1");
    let (_dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));

    let data = store
        .load_data(Some(sw.id), Some(Vec::new()))
        .expect("load");

    assert_eq!(data.session, Some(sw));
    assert!(data.context.sessions.is_empty());
    assert_eq!(data.context.folders.len(), 1);
}

#[test]
fn without_an_index_every_session_file_is_read() {
    let lab = folder("Lab", None);
    let sessions: Vec<Session> = (0..5)
        .map(|n| ssh_session(&format!("sw{n}"), lab.id, "h"))
        .collect();
    let (_dir, store) = store_with(std::slice::from_ref(&lab), &sessions);

    let context = store.load_data(None, None).expect("load").context;

    assert_eq!(context.sessions.len(), 5);
    assert!(sessions.iter().all(|s| context.has_session(s.id)));
}

#[test]
fn a_save_checks_the_jump_host_against_the_store_not_the_index() {
    use super::super::form::{Edit, FieldPolicy};
    use super::super::general::JumpDraft;

    let lab = folder("Lab", None);
    let sw = ssh_session("sw", lab.id, "10.0.0.1");
    let (_dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
    let stale = info("removed since", "gone.example");
    let mut form = SessionForm::from_session(&sw, FieldPolicy::default());
    form.edit(Edit::Jump(JumpDraft::Session(stale.id)))
        .expect("jump");
    let context = store
        .load_data(None, Some(vec![stale]))
        .expect("load")
        .context;
    assert!(
        form.validate(&context).is_empty(),
        "the index still lists it"
    );

    assert!(matches!(
        store.save(&form),
        Err(EditorError::Invalid(FormError {
            kind: crate::dialogs::session_editor::ErrorKind::JumpMissing,
            ..
        }))
    ));
}

#[test]
fn a_custom_set_starts_from_the_given_profile_then_modern() {
    let (_dir, store) = store_with(&[], &[]);
    let chosen = SshConfigProfile {
        ciphers: vec!["aes256-gcm@openssh.com".to_owned()],
        compression: SshConfigProfile::compression_for(true),
        ..SshConfigProfile::blank("Chosen".to_owned())
    };
    save_ssh_profile(&store, &chosen);
    let context = store.load_data(None, None).expect("load").context;
    let modern = AlgorithmsForm::preset(&AlgorithmProfile::modern().to_core());

    assert_eq!(context.start_algorithms(None), modern);
    assert_eq!(
        context.start_algorithms(Some(SshConfigProfileId::random())),
        modern
    );
    let started = context.start_algorithms(Some(chosen.id));
    assert_eq!(started.ciphers, ["aes256-gcm@openssh.com"]);
    assert_eq!(started.compression, InlineCompression::Both);
}

#[test]
fn the_terminal_profiles_reach_the_context() {
    let (dir, store) = store_with(&[], &[]);
    let color = ColorProfile::blank("Solarized".to_owned());
    ProfileStore::<ColorProfile>::open(dir.path())
        .expect("open")
        .save(&color)
        .expect("save");
    let keepalive = KeepaliveProfile::blank("Quiet".to_owned());
    ProfileStore::<KeepaliveProfile>::open(dir.path())
        .expect("open")
        .save(&keepalive)
        .expect("save");

    let context = store.load_data(None, None).expect("load").context;

    assert_eq!(context.color_profiles.len(), 1);
    assert_eq!(context.color_profiles[0].name, "Solarized");
    assert_eq!(
        context.highlight_profiles.len(),
        HighlightProfile::builtins().len(),
        "only the built-ins"
    );
    assert_eq!(
        context.keepalive_profiles.len(),
        1 + KeepaliveProfile::builtins().len(),
        "the stored profile and the built-ins"
    );
    assert!(
        context
            .keepalive_profiles
            .iter()
            .any(|profile| profile.id == keepalive.id)
    );
}

/// What each protocol's profile store lists, with `provided`, in the picker's order.
fn listed_by_the_stores(dir: &Path, provided: &ProvidedProfiles) -> Vec<ProtocolProfileInfo> {
    use transitus_core::model::{
        FtpProtocolProfile, RdpProtocolProfile, ScpProtocolProfile, SerialProtocolProfile,
        SftpProtocolProfile, SshProtocolProfile, TelnetProtocolProfile, VncProtocolProfile,
    };
    use transitus_core::profiles::protocol::ProtocolKind as Kind;

    fn of<P: Kind>(dir: &Path, provided: &ProvidedProfiles) -> Vec<ProtocolProfileInfo> {
        ProfileStore::<P>::open(dir)
            .expect("open")
            .with_provided(provided)
            .list()
            .expect("list")
            .into_iter()
            .map(|entry| ProtocolProfileInfo {
                protocol: P::PROTOCOL,
                profile: ProfileInfo {
                    id: entry.id,
                    name: entry.name,
                    builtin: entry.builtin,
                    managed: entry.managed,
                },
            })
            .collect()
    }
    [
        of::<SshProtocolProfile>(dir, provided),
        of::<SftpProtocolProfile>(dir, provided),
        of::<ScpProtocolProfile>(dir, provided),
        of::<TelnetProtocolProfile>(dir, provided),
        of::<SerialProtocolProfile>(dir, provided),
        of::<RdpProtocolProfile>(dir, provided),
        of::<VncProtocolProfile>(dir, provided),
        of::<FtpProtocolProfile>(dir, provided),
    ]
    .concat()
}

#[test]
fn the_protocol_profile_picker_lists_what_each_profile_store_lists() {
    use transitus_core::model::{RdpProtocolProfile, SshProtocolProfile};
    use transitus_core::settings::ProvidedProfile;

    let (dir, store) = store_with(&[], &[]);
    let ssh = ProfileStore::<SshProtocolProfile>::open(dir.path()).expect("open");
    for name in ["lab", "Core", "edge"] {
        ssh.save(&SshProtocolProfile::blank(name.to_owned()))
            .expect("save");
    }
    ProfileStore::<RdpProtocolProfile>::open(dir.path())
        .expect("open")
        .save(&RdpProtocolProfile::blank("Desk".to_owned()))
        .expect("save");
    let (managed, _) = ProvidedProfile::from_text(
        "{ protocol = \"ssh\", id = \"0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01\", name = \"Managed\" }",
    )
    .expect("parses");
    let mut provided = ProvidedProfiles::default();
    provided.admit(managed).expect("admitted");

    let (infos, _, parents) = store.protocol_profiles(&provided);

    assert_eq!(infos, listed_by_the_stores(dir.path(), &provided));
    assert_eq!(infos.len(), 8 + 3 + 1 + 1, "built-ins, stored and provided");
    assert!(infos.iter().any(|info| info.profile.managed));
    for info in &infos {
        assert!(parents.set().profile(info.profile.id).is_some());
    }
}

#[test]
fn the_known_tags_are_the_tags_of_sessions_profiles_and_credentials_once_each_in_tag_order() {
    use transitus_core::model::{CredentialRef, SshProtocolProfile};

    let lab = folder("Lab", None);
    let sw = ssh_session("sw", lab.id, "10.0.0.1");
    let (dir, store) = store_with(&[lab], std::slice::from_ref(&sw));
    let mut profile = SshProtocolProfile::blank("edge".to_owned());
    profile.tags = vec!["Edge".to_owned(), "keep".to_owned()];
    ProfileStore::<SshProtocolProfile>::open(dir.path())
        .expect("open")
        .save(&profile)
        .expect("save");

    let mut context = store.load_data(None, None).expect("load").context;
    assert_eq!(context.known_tags, ["Edge", "keep"]);

    context.set_credentials(vec![
        CredentialName::new(CredentialRef::random(), None).with_tags(vec![
            "prod".to_owned(),
            "core".to_owned(),
            "keep".to_owned(),
        ]),
    ]);
    assert_eq!(context.known_tags, ["core", "Edge", "keep", "prod"]);

    context.set_credentials(Vec::new());
    assert_eq!(context.known_tags, ["Edge", "keep"], "the stored tags stay");
}

#[test]
fn saving_an_unrelated_edit_keeps_the_terminal_settings_order_and_ssh_options() {
    use super::super::form::{Edit, FieldPolicy};
    use transitus_core::model::{
        ColorProfileId, ProfileChoice, ProtocolConfig, SessionLogging, TerminalSettings,
    };

    let lab = folder("Lab", None);
    let mut sw = ssh_session("sw", lab.id, "10.0.0.1");
    sw.order = Some(3);
    sw.terminal = TerminalSettings {
        color_profile: Some(ProfileChoice::Use(ColorProfileId::random())),
        logging: SessionLogging::On,
        ..TerminalSettings::default()
    };
    if let ProtocolConfig::Ssh(config) = &mut sw.protocol {
        config.options.agent_forwarding = Some(true);
    }
    let (_dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
    let mut form = SessionForm::from_session(&sw, FieldPolicy::default());
    form.edit(Edit::Name("renamed".to_owned())).expect("name");

    let saved = store.save(&form).expect("save");

    let stored = store.sessions.load(sw.id).expect("load").into_value();
    assert_eq!(stored, saved);
    assert_eq!(stored.name, "renamed");
    assert_eq!(stored.terminal, sw.terminal);
    assert_eq!(stored.order, Some(3));
    assert_eq!(stored.protocol, sw.protocol);
}

#[test]
fn a_template_is_saved_and_a_bad_one_is_refused_without_touching_the_file() {
    use super::super::form::{Edit, ErrorKind, FieldPolicy};
    use super::super::tab_title::TabTitleEdit;
    use transitus_core::model::TabTitleMode;
    use transitus_core::tab_title::TemplateProblem;

    let lab = folder("Lab", None);
    let sw = ssh_session("sw", lab.id, "10.0.0.1");
    let (_dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
    let mut form = SessionForm::from_session(&sw, FieldPolicy::default());
    form.edit(Edit::TabTitle(TabTitleEdit::Mode(TabTitleMode::Template)))
        .expect("mode");
    form.edit(Edit::TabTitle(TabTitleEdit::Template(
        "{prompt:Password}".to_owned(),
    )))
    .expect("template");

    let refused = store.save(&form);

    assert!(matches!(
        refused,
        Err(EditorError::Invalid(FormError {
            kind: ErrorKind::TabTitleTemplate(TemplateProblem::Unknown),
            ..
        }))
    ));
    assert_eq!(store.sessions.load(sw.id).expect("load").into_value(), sw);

    form.edit(Edit::TabTitle(TabTitleEdit::Template(
        "{user}@{host}:{port}".to_owned(),
    )))
    .expect("template");
    let saved = store.save(&form).expect("a valid template saves");

    let stored = store.sessions.load(sw.id).expect("load").into_value();
    assert_eq!(stored, saved);
    assert_eq!(stored.terminal.tab_title.mode, TabTitleMode::Template);
    assert_eq!(stored.terminal.tab_title.template, "{user}@{host}:{port}");
}

#[test]
fn saving_an_edit_of_a_removed_session_reports_it_gone() {
    use super::super::form::FieldPolicy;
    let lab = folder("Lab", None);
    let sw = ssh_session("sw", lab.id, "10.0.0.1");
    let (_dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
    let data = store.load_data(Some(sw.id), None).expect("load");
    let session = data.session.clone().expect("session");
    let form = SessionForm::from_session(&session, FieldPolicy::default());
    delete_session(&store, sw.id);

    assert!(matches!(store.save(&form), Err(EditorError::Gone)));
}
