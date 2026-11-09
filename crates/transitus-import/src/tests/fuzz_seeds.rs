//! The `import_native` fuzz seeds that carry protocol profiles, and the check that every
//! committed seed still decodes and validates.

use std::path::PathBuf;

use transitus_core::button_bar::{BarAssignments, SessionBar};
use transitus_core::model::{BroadcastGroup, BroadcastGroupId};

use super::protocol_profiles::defaults_source;
use super::*;

const SEED_NAME: &str = "protocol_profiles";

pub(super) fn corpus_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/import_native")
}

/// A source with profiles of two protocols (an SSH one with a connect-through unit), default
/// pointers, a broadcast group, bar assignments and settings, everything selected.
fn protocol_profile_seed() -> (Install, Selection) {
    let (source, ..) = defaults_source();
    let sessions = source.stores.sessions.list().expect("sessions");
    let bars = source.stores.button_bars.list().expect("bars");
    source.save(&BroadcastGroup {
        id: BroadcastGroupId::random(),
        name: "Team".into(),
        session_ids: sessions.clone(),
        schema_version: BroadcastGroup::SCHEMA_VERSION,
    });
    source
        .stores
        .bar_assignments
        .save(&BarAssignments {
            default_bar: bars.first().copied(),
            overrides: sessions
                .iter()
                .take(1)
                .map(|&session| SessionBar {
                    session,
                    bar: bars[0],
                })
                .collect(),
            schema_version: BarAssignments::SCHEMA_VERSION,
        })
        .expect("assignments");
    source.set_settings(&portable::changed_settings(None));
    let selection = Selection {
        bar_assignments: true,
        settings: true,
        ..Selection::everything(&source.stores).expect("everything")
    };
    (source, selection)
}

/// Rewrites the two `protocol_profiles` seed files; run by hand after a bundle format change.
#[test]
#[ignore = "regenerates fuzz/corpus/import_native/protocol_profiles.*"]
fn regenerate_the_protocol_profile_fuzz_seeds() {
    let (source, selection) = protocol_profile_seed();
    let bundle = Exporter::new(&source.stores)
        .with_settings(&source.settings_folder())
        .bundle(&selection)
        .expect("bundle");
    let dir = corpus_dir();
    std::fs::write(
        dir.join(format!("{SEED_NAME}.payload")),
        &*bundle.to_payload().expect("payload"),
    )
    .expect("write payload");
    std::fs::write(
        dir.join(format!("{SEED_NAME}.envelope")),
        source.export_with_settings(&selection),
    )
    .expect("write envelope");
}

#[test]
fn every_import_native_seed_decodes_and_validates() {
    let mut payloads = 0;
    for entry in std::fs::read_dir(corpus_dir()).expect("corpus") {
        let path = entry.expect("entry").path();
        if path.extension().is_some_and(|ext| ext == "payload") {
            let bytes = std::fs::read(&path).expect("seed");
            let bundle = ImportBundle::from_payload(&bytes)
                .unwrap_or_else(|err| panic!("{} decodes: {err}", path.display()));
            bundle
                .validate()
                .unwrap_or_else(|err| panic!("{} validates: {err}", path.display()));
            payloads += 1;
        }
    }
    assert!(payloads >= 4, "the seeds are present");
}

#[test]
fn the_protocol_profile_seed_reaches_every_part_of_the_bundle() {
    let dir = corpus_dir();
    let bundle = ImportBundle::from_payload(
        &std::fs::read(dir.join(format!("{SEED_NAME}.payload"))).expect("payload seed"),
    )
    .expect("payload decodes");
    let entities = &bundle.entities;
    assert!(!entities.ssh_protocol_profiles.is_empty());
    assert!(!entities.rdp_protocol_profiles.is_empty());
    assert!(
        entities
            .ssh_protocol_profiles
            .iter()
            .any(|profile| profile.connect_through.connect_through.is_some())
    );
    assert!(entities.protocol_defaults.is_some());
    assert!(!entities.broadcast_groups.is_empty());
    assert!(entities.bar_assignments.is_some());
    assert!(entities.settings.is_some());

    let envelope = std::fs::read(dir.join(format!("{SEED_NAME}.envelope"))).expect("envelope seed");
    let opened = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&envelope)
        .expect("the envelope opens with the test passphrase");
    assert_eq!(opened.entities, bundle.entities);
}
