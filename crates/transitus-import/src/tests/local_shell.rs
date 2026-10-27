//! Export and import of local shell sessions, their protocol profiles and the Local shell default.

use std::path::PathBuf;

use transitus_core::model::{
    LocalShellConfig, LocalShellProtocolProfile, ProfileProtocol, ProtocolProfileId,
};

use super::*;

fn local_shell_session(name: &str) -> Session {
    Session {
        protocol: ProtocolConfig::LocalShell(LocalShellConfig::default()),
        tags: Vec::new(),
        ..ssh_session(name, None)
    }
}

/// A local shell session that uses a named Local shell profile, which is also the default.
fn local_shell_source() -> (Install, Session, LocalShellProtocolProfile) {
    let install = Install::new();
    let mut profile = LocalShellProtocolProfile::empty("Workstation".into());
    profile.tab_title.tab_title = TabTitle {
        mode: TabTitleMode::Template,
        template: "{name} shell".into(),
    };
    install.save(&profile);
    install
        .stores
        .set_default_profile(ProfileProtocol::LocalShell, Some(profile.id))
        .expect("default");
    let mut session = local_shell_session("Local");
    session.protocol_profile = Some(profile.id);
    install.save(&session);
    (install, session, profile)
}

#[test]
fn a_local_shell_session_its_profile_and_the_default_round_trip() {
    let (source, session, profile) = local_shell_source();
    let file = source.export(&Selection::everything(&source.stores).expect("everything"));

    let mut target = Install::new();
    let mut preview = target.preview(&file).expect("preview");
    assert!(preview.has_default_profiles());
    assert!(preview.items().iter().all(|item| item.note.is_none()));
    preview.make_imported_defaults(true);
    preview
        .apply(&Resolutions::new(), &mut target.target())
        .expect("import");

    assert_eq!(target.load(&session), Some(session));
    assert_eq!(target.load(&profile), Some(profile.clone()));
    assert_eq!(
        target
            .stores
            .default_profile(ProfileProtocol::LocalShell)
            .expect("default"),
        Some(profile.id)
    );
}

#[test]
fn a_local_shell_profile_is_listed_and_renamed_like_any_other() {
    let (source, session, profile) = local_shell_source();
    let bundle = Exporter::new(&source.stores)
        .bundle(&Selection {
            sessions: vec![session.id],
            ..Selection::default()
        })
        .expect("bundle");
    assert_eq!(
        bundle.entities.protocol_profile_labels(),
        ["Local shell: Workstation"]
    );
    let file = source.export(&Selection::everything(&source.stores).expect("everything"));

    let mut target = Install::new();
    target.save(&LocalShellProtocolProfile {
        name: "Mine".into(),
        ..profile.clone()
    });
    let report = target
        .import(&file, &Resolutions::all(ConflictResolution::Rename))
        .expect("import");

    let [renamed] = report.renamed.as_slice() else {
        panic!("one rename: {:?}", report.renamed);
    };
    assert_eq!(renamed.from, profile.item());
    let imported = target.load(&session).expect("session");
    assert_eq!(
        imported.protocol_profile,
        Some(ProtocolProfileId(renamed.to.id)),
        "the session follows its renamed profile"
    );
}

#[test]
fn a_local_shell_session_is_noted_but_still_imported_when_local_shells_are_off() {
    let (source, session, _) = local_shell_source();
    let ssh = ssh_session("remote", None);
    source.save(&ssh);
    let file = source.export(&Selection::everything(&source.stores).expect("everything"));
    let bundle = || {
        NativeImporter::new(passphrase(PASSPHRASE))
            .parse(&file)
            .expect("parse")
    };

    let mut target = Install::new();
    let allowed = ImportPreview::new(bundle(), &target.target()).expect("preview");
    assert!(allowed.items().iter().all(|item| item.note.is_none()));

    fn off(install: &mut Install) -> ImportTarget<'_> {
        ImportTarget::new(&install.stores, &NoScriptEngine).with_local_shells_allowed(false)
    }
    let preview = ImportPreview::new(bundle(), &off(&mut target)).expect("preview");
    let noted: Vec<(ItemRef, ItemNote)> = preview
        .items()
        .iter()
        .filter_map(|item| Some((item.item, item.note?)))
        .collect();
    assert_eq!(noted, [(session.item(), ItemNote::LocalShellsOff)]);
    assert_eq!(
        ItemNote::LocalShellsOff.to_string(),
        "Local shells are turned off by your administrator; it is imported but will not open"
    );

    preview
        .apply(&Resolutions::new(), &mut off(&mut target))
        .expect("import");
    assert_eq!(target.load(&session), Some(session));
    assert_eq!(target.load(&ssh), Some(ssh));
}

/// The committed seed was written before local shells existed: eight profile kinds and a
/// defaults table without the `local_shell` key.
#[test]
fn a_bundle_from_before_local_shells_imports_without_any() {
    let seed = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fuzz/corpus/import_native/protocol_profiles.payload");
    let bytes = std::fs::read(seed).expect("seed");
    assert!(
        !String::from_utf8_lossy(&bytes).contains("local_shell"),
        "the seed predates local shells"
    );

    let bundle = ImportBundle::from_payload(&bytes).expect("an older bundle reads");
    let entities = &bundle.entities;
    assert!(entities.local_shell_protocol_profiles.is_empty());
    assert!(
        entities
            .protocol_defaults
            .as_ref()
            .is_some_and(|defaults| defaults.ssh.is_some() && defaults.local_shell.is_none())
    );
    assert!(
        entities
            .sessions
            .iter()
            .all(|session| !matches!(session.protocol, ProtocolConfig::LocalShell(_)))
    );

    let target = Install::new();
    let settings = target.settings_folder();
    let preview = ImportPreview::new(
        bundle,
        &ImportTarget::new(&target.stores, &NoScriptEngine).with_settings(&settings),
    )
    .expect("preview");
    assert!(preview.has_default_profiles());
    assert!(!preview.items().is_empty());
}

#[test]
fn leaving_credentials_out_passes_over_local_shells_which_hold_none() {
    let left_out = CredentialRef::random();
    let mut bundle = ImportBundle {
        entities: Entities {
            sessions: vec![local_shell_session("Local")],
            local_shell_protocol_profiles: vec![LocalShellProtocolProfile::empty("p".into())],
            ..Entities::default()
        },
        ..ImportBundle::default()
    };
    let before = bundle.entities.clone();

    let cleared = bundle.without_credential_refs(&HashSet::from([left_out]));

    assert!(cleared.is_empty());
    assert_eq!(bundle.entities, before);
}
