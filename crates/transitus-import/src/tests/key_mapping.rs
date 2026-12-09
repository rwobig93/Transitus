//! Export and import of key mapping profiles and the units that name them.

use transitus_core::model::{
    ChordKey, KeyBinding, KeyChord, KeyMappingProfile, KeyMappingProfileId,
    LocalShellProtocolProfile, ProfileChoice,
};
use transitus_core::profiles::ProfileKind;

use super::*;

fn custom_mapping() -> KeyMappingProfile {
    let mut profile = KeyMappingProfile::blank("Switch console".into());
    profile.bindings.push(KeyBinding::send(
        KeyChord::plain(ChordKey::Backspace),
        "{key:ctrl-h}",
    ));
    profile
}

fn session_using(name: &str, mapping: KeyMappingProfileId) -> Session {
    let mut session = ssh_session(name, None);
    session.terminal.key_mapping_profile = Some(ProfileChoice::Use(mapping));
    session
}

#[test]
fn a_session_brings_its_custom_key_mapping_and_the_bundle_round_trips_it() {
    let source = Install::new();
    let mapping = custom_mapping();
    source.save(&mapping);
    let session = session_using("console", mapping.id);
    source.save(&session);
    let file = source.export(&Selection {
        sessions: vec![session.id],
        ..Selection::default()
    });

    let mut target = Install::new();
    let report = target.import(&file, &Resolutions::new()).expect("import");

    assert_eq!(target.load(&mapping), Some(mapping.clone()));
    assert_eq!(target.load(&session), Some(session));
    assert_eq!(report.added.len(), 2);
}

#[test]
fn a_built_in_key_mapping_is_never_exported() {
    let source = Install::new();
    let session = session_using("console", KeyMappingProfileId::BUILTIN_DEFAULT);
    source.save(&session);
    let selection = Selection {
        sessions: vec![session.id],
        ..Selection::default()
    };
    let bundle = Exporter::new(&source.stores)
        .bundle(&selection)
        .expect("bundle");

    assert!(bundle.entities.key_mapping_profiles.is_empty());
    assert!(
        <KeyMappingProfile as ProfileKind>::is_builtin(KeyMappingProfileId::BUILTIN_DEFAULT),
        "the default mapping is a built-in"
    );
}

#[test]
fn a_bundle_without_key_mappings_writes_no_key_for_them() {
    let entities = Entities::default();
    let json = serde_json::to_string(&entities).expect("json");
    assert!(!json.contains("key_mapping_profiles"), "{json}");
}

#[test]
fn a_renamed_key_mapping_is_followed_by_sessions_and_protocol_profiles() {
    let source = Install::new();
    let mapping = custom_mapping();
    source.save(&mapping);
    let session = session_using("console", mapping.id);
    source.save(&session);
    let mut profile = LocalShellProtocolProfile::empty("Shell".into());
    profile.terminal.key_mapping_profile = Some(ProfileChoice::Use(mapping.id));
    source.save(&profile);
    let file = source.export(&Selection::everything(&source.stores).expect("everything"));

    let mut target = Install::new();
    target.save(&KeyMappingProfile {
        name: "Mine".into(),
        ..mapping.clone()
    });
    let report = target
        .import(&file, &Resolutions::all(ConflictResolution::Rename))
        .expect("import");

    let renamed = report
        .renamed
        .iter()
        .find(|renamed| renamed.from == mapping.item())
        .expect("the mapping is renamed");
    let copy = KeyMappingProfileId(renamed.to.id);
    let stored = target
        .stores
        .key_mapping_profiles
        .load(copy)
        .expect("copy")
        .into_value();
    assert_eq!(stored.name, format!("{}{RENAMED_SUFFIX}", mapping.name));
    assert_eq!(stored.bindings, mapping.bindings);
    let imported = target.load(&session).expect("session");
    assert_eq!(
        imported.terminal.key_mapping_profile,
        Some(ProfileChoice::Use(copy))
    );
    let imported_profile = target
        .stores
        .local_shell_protocol_profiles
        .load(profile.id)
        .expect("profile")
        .into_value();
    assert_eq!(
        imported_profile.terminal.key_mapping_profile,
        Some(ProfileChoice::Use(copy))
    );
}
