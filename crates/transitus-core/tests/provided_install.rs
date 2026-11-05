//! The installed provided profiles reach every store and resolver opened afterwards. A test
//! binary of its own: installing is process-wide and would show up in the library's tests.

use transitus_core::model::{
    ProtocolConfig, Session, SessionId, SshProtocolProfile, SshSessionConfig, TerminalSettings,
};
use transitus_core::profiles::{PolicyBaseline, ProfileStore, ProtocolProfileSet, ReadOnly};
use transitus_core::settings::{ProvidedProfile, ProvidedProfiles};

#[test]
fn installed_provided_profiles_are_listed_and_resolved_by_stores_opened_afterwards() {
    let dir = tempfile::tempdir().expect("tempdir");
    let before = ProfileStore::<SshProtocolProfile>::open(dir.path()).expect("open");

    let (profile, _) = ProvidedProfile::from_text(
        "{ protocol = \"ssh\", id = \"0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01\", name = \"Managed\", endpoint = { port = 2200 } }",
    )
    .expect("parses");
    let id = profile.id();
    let mut provided = ProvidedProfiles::default();
    provided.admit(profile).expect("admitted");
    provided.install();

    let store = ProfileStore::<SshProtocolProfile>::open(dir.path()).expect("open");
    assert!(
        store
            .list()
            .expect("list")
            .iter()
            .any(|entry| entry.id == id && entry.managed)
    );
    assert_eq!(store.read_only_reason(id), Some(ReadOnly::Managed));
    assert_eq!(
        before.read_only_reason(id),
        None,
        "an open store keeps what it read"
    );

    let session = Session {
        accent: None,
        id: SessionId::random(),
        name: "s".to_owned(),
        folder: None,
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: "h".to_owned(),
            port: None,
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: Some(id),
        terminal: TerminalSettings::default(),
        order: None,
    };
    for set in [
        ProtocolProfileSet::load(dir.path(), &PolicyBaseline::default()),
        ProtocolProfileSet::new(&PolicyBaseline::default()),
    ] {
        assert_eq!(set.resolve(&session).port(), Some(2200));
    }
}
