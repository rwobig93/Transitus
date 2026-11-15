//! Link entries and credential sources in the native export.

use std::path::PathBuf;
use std::sync::Arc;

use transitus_core::model::{
    BitwardenDataDir, CredentialSources, SourceConfig, SourceKind, SourceUnlock,
};
use transitus_vault::{
    CredentialSource, EntryOrigin, ExternalKind, ExternalLink, FakeSource, LinkEntry, SourceId,
};

use super::*;

const SOURCE_PASSWORD: &str = "SOURCE-PASSWORD-SENTINEL-8a1c";
const ITEM_SECRET: &str = "ITEM-SECRET-SENTINEL-4e9d";
const LINK_LABEL: &str = "db admin";
const LINK_USERNAME: &str = "dbadmin";
const SEED_NAME: &str = "links";

impl Install {
    fn sources_folder(&self) -> SourcesFolder {
        SourcesFolder::new(&self.config())
    }

    /// Adds a source to this install, unlocked by a vault entry.
    fn configure_source(&self, id: SourceId, name: &str, database: PathBuf) -> SourceConfig {
        let config = SourceConfig {
            id: id.0,
            name: name.to_owned(),
            kind: SourceKind::KeePass {
                database,
                key_file: None,
            },
            unlock: SourceUnlock::VaultEntry(CredentialRef::random()),
        };
        self.sources_folder()
            .update(&mut |sources| sources.sources.push(config.clone()))
            .expect("save sources");
        config
    }

    fn sources(&self) -> CredentialSources {
        self.sources_folder().current().expect("sources")
    }

    fn import_with_sources(
        &mut self,
        bytes: &[u8],
        resolutions: &Resolutions,
    ) -> Result<ImportReport> {
        let folder = self.sources_folder();
        let bundle = NativeImporter::new(passphrase(PASSPHRASE)).parse(bytes)?;
        let preview = {
            let target = self.target().with_credential_sources(&folder);
            ImportPreview::new(bundle, &target)?
        };
        let mut target = self.target().with_credential_sources(&folder);
        preview.apply(resolutions, &mut target)
    }
}

/// A source install: an unlocked fake source holding one item that a link points at, a
/// configured source for it and a session that uses the link.
struct Linked {
    install: Install,
    source: Arc<FakeSource>,
    link: CredentialRef,
    session: Session,
    config: SourceConfig,
}

fn linked(database: PathBuf) -> Linked {
    let mut install = Install::new();
    let source = FakeSource::new(SOURCE_PASSWORD);
    let item = source.add_item("db", Some("item-user"), ITEM_SECRET);
    install
        .vault
        .attach_source(Arc::clone(&source) as Arc<dyn CredentialSource>);
    let entry = LinkEntry::new(ExternalLink {
        source: source.id(),
        item,
        expects: ExternalKind::Password,
    })
    .with_label(LINK_LABEL)
    .expect("label")
    .with_username(LINK_USERNAME)
    .expect("username")
    .with_tags(["prod", "db"])
    .expect("tags");
    install.vault.put_link(&entry).expect("put link");
    let config = install.configure_source(source.id(), "Work vault", database);
    let mut session = ssh_session("db", None);
    ssh_config(&mut session).credential = Some(entry.id.into());
    install.save(&session);
    Linked {
        install,
        source,
        link: entry.id,
        session,
        config,
    }
}

fn database() -> PathBuf {
    std::env::temp_dir().join("transitus-import-test-missing.kdbx")
}

fn selection(linked: &Linked) -> Selection {
    Selection {
        sessions: vec![linked.session.id],
        include_credentials: true,
        ..Selection::default()
    }
}

fn export_linked(linked: &Linked) -> Vec<u8> {
    let folder = linked.install.sources_folder();
    Exporter::new(&linked.install.stores)
        .with_vault(&linked.install.vault)
        .with_credential_sources(&folder)
        .with_kdf(FAST)
        .export(&selection(linked), &passphrase(PASSPHRASE))
        .expect("export")
}

fn bundle_of(linked: &Linked, folder: &SourcesFolder) -> ImportBundle {
    Exporter::new(&linked.install.stores)
        .with_vault(&linked.install.vault)
        .with_credential_sources(folder)
        .bundle(&selection(linked))
        .expect("bundle")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn link_item(linked: &Linked) -> ItemRef {
    ItemRef {
        kind: ItemKind::Credential,
        id: linked.link.0,
    }
}

#[test]
fn a_file_without_links_stays_version_1() {
    let mut install = Install::new();
    let entry = VaultEntry::new(EntryKind::Password(Secret::new(SENTINEL.to_owned())));
    install.vault.put_entry(&entry).expect("put entry");
    let mut session = ssh_session("plain", None);
    ssh_config(&mut session).credential = Some(entry.id.into());
    install.save(&session);

    let file = install.export(&Selection {
        sessions: vec![session.id],
        include_credentials: true,
        ..Selection::default()
    });

    assert_eq!(file[VERSION_AT..VERSION_AT + 2], 1u16.to_be_bytes());
}

#[test]
fn a_link_is_exported_as_a_link_and_no_secret_leaves_the_source() {
    let linked = linked(database());
    let folder = linked.install.sources_folder();
    let bundle = bundle_of(&linked, &folder);

    assert!(bundle.credentials.is_empty(), "no local secret is involved");
    let [link] = bundle.entities.links.as_slice() else {
        panic!("one link");
    };
    assert_eq!(link.entry.id, linked.link);
    assert_eq!(link.entry.label.as_deref(), Some(LINK_LABEL));
    assert_eq!(
        link.entry
            .username
            .as_ref()
            .map(|username| username.expose_secret().as_str()),
        Some(LINK_USERNAME)
    );
    assert_eq!(link.entry.tags, ["db", "prod"]);
    assert_eq!(linked.source.fetches(), 0, "the source was never read");

    let payload = bundle.to_payload().expect("payload");
    assert!(!contains(&payload, ITEM_SECRET.as_bytes()));
    assert!(!contains(&payload, SOURCE_PASSWORD.as_bytes()));
    assert!(contains(&payload, b"Work vault"));
    // How the source is unlocked stays on this computer.
    let sources = linked.install.sources();
    let SourceUnlock::VaultEntry(unlock) = sources.sources[0].unlock else {
        panic!("unlocked by a vault entry");
    };
    assert!(!contains(&payload, unlock.0.as_bytes()));
    assert!(!contains(&payload, b"vault_entry"));

    let file = export_linked(&linked);
    assert_eq!(file[VERSION_AT..VERSION_AT + 2], 2u16.to_be_bytes());
    assert!(!contains(&file, ITEM_SECRET.as_bytes()));
    assert_eq!(linked.source.fetches(), 0);
}

#[test]
fn links_and_sources_round_trip_into_another_install() {
    let linked = linked(database());
    let file = export_linked(&linked);

    let mut target = Install::new();
    let report = target
        .import_with_sources(&file, &Resolutions::default())
        .expect("import");

    assert_eq!(report.sources_added, [linked.config.id]);
    assert!(report.sources_kept.is_empty() && report.sources_unusable.is_empty());
    assert!(report.added.contains(&link_item(&linked)));
    let Ok(EntryOrigin::External(link)) = target.vault.entry_origin(linked.link) else {
        panic!("a link");
    };
    assert_eq!(link.source, linked.source.id());
    assert_eq!(link.expects, ExternalKind::Password);
    let summary = target
        .vault
        .list_summaries()
        .expect("summaries")
        .into_iter()
        .find(|summary| summary.id == linked.link)
        .expect("listed");
    assert_eq!(summary.label.as_deref(), Some(LINK_LABEL));
    assert_eq!(summary.username.as_deref(), Some(LINK_USERNAME));
    assert_eq!(summary.tags, ["db", "prod"]);
    assert_eq!(summary.source, Some(linked.source.id()));

    let imported = target.sources();
    let config = imported.get(linked.config.id).expect("source imported");
    assert_eq!(config.name, "Work vault");
    assert_eq!(config.kind, linked.config.kind);
    assert_eq!(config.unlock, SourceUnlock::Ask);

    let again = target
        .import_with_sources(&file, &Resolutions::default())
        .expect("second import");
    assert!(again.added.is_empty() && again.overwritten.is_empty());
    assert!(again.sources_added.is_empty());
    assert_eq!(target.sources().sources.len(), 1);
}

#[test]
fn a_source_whose_path_does_not_exist_here_is_still_imported() {
    let linked = linked(database());
    assert!(!database().exists());
    let file = export_linked(&linked);

    let mut target = Install::new();
    target
        .import_with_sources(&file, &Resolutions::default())
        .expect("import");

    let imported = target.sources();
    let config = imported.get(linked.config.id).expect("source imported");
    assert!(matches!(
        &config.kind,
        SourceKind::KeePass { database: path, .. } if *path == database()
    ));
}

#[test]
fn a_source_with_a_path_from_another_system_is_reported_and_not_stored() {
    let linked = linked(database());
    let folder = linked.install.sources_folder();
    let mut bundle = bundle_of(&linked, &folder);
    bundle.entities.credential_sources[0].kind = SourceKind::KeePass {
        database: PathBuf::from("relative/work.kdbx"),
        key_file: None,
    };

    let mut target = Install::new();
    let target_folder = target.sources_folder();
    let preview = ImportPreview::new(
        bundle,
        &target.target().with_credential_sources(&target_folder),
    )
    .expect("preview");
    let report = preview
        .apply(
            &Resolutions::default(),
            &mut target.target().with_credential_sources(&target_folder),
        )
        .expect("import");

    assert_eq!(report.sources_unusable, [linked.config.id]);
    assert!(target.sources().sources.is_empty());
    assert!(matches!(
        target.vault.entry_origin(linked.link),
        Ok(EntryOrigin::External(_))
    ));
}

#[test]
fn a_source_id_that_is_already_configured_keeps_the_local_source() {
    let linked = linked(database());
    let file = export_linked(&linked);

    let mut target = Install::new();
    let local = target.configure_source(
        SourceId(linked.config.id),
        "Local name",
        std::env::temp_dir().join("elsewhere.kdbx"),
    );

    let report = target
        .import_with_sources(&file, &Resolutions::default())
        .expect("import");

    assert_eq!(report.sources_kept, [linked.config.id]);
    assert!(report.sources_added.is_empty());
    assert_eq!(target.sources().sources, [local]);
}

#[test]
fn without_a_sources_target_the_links_import_and_the_sources_are_left_out() {
    let linked = linked(database());
    let file = export_linked(&linked);

    let mut target = Install::new();
    let report = target
        .import(&file, &Resolutions::default())
        .expect("import");

    assert!(report.sources_added.is_empty());
    assert!(matches!(
        target.vault.entry_origin(linked.link),
        Ok(EntryOrigin::External(_))
    ));
}

#[test]
fn a_link_over_a_local_entry_is_a_conflict_that_overwriting_cannot_resolve() {
    let linked = linked(database());
    let file = export_linked(&linked);

    let mut target = Install::new();
    let mut local = VaultEntry::new(EntryKind::Password(Secret::new(SENTINEL.to_owned())));
    local.id = linked.link;
    target.vault.put_entry(&local).expect("put entry");

    let preview = target.preview(&file).expect("preview");
    let item = link_item(&linked);
    assert!(
        preview
            .items()
            .iter()
            .any(|p| p.item == item && p.status == ItemStatus::Conflict)
    );
    let mut resolutions = Resolutions::new();
    resolutions.set(item, ConflictResolution::Overwrite);
    let report = preview
        .apply(&resolutions, &mut target.target())
        .expect("import");

    assert_eq!(report.kind_conflicts, [item]);
    assert!(report.skipped.contains(&item) && !report.overwritten.contains(&item));
    assert!(matches!(
        target.vault.entry_origin(linked.link),
        Ok(EntryOrigin::Local)
    ));
}

#[test]
fn a_local_credential_over_a_link_is_skipped_and_the_rest_imports() {
    let mut linked = linked(database());
    let mut over_link = VaultEntry::new(EntryKind::Password(Secret::new(SENTINEL.to_owned())));
    over_link.id = linked.link;
    let fresh_id = CredentialRef::random();
    let mut bundle = ImportBundle::default();
    bundle.credentials.push(over_link);
    bundle.credentials.push(VaultEntry {
        id: fresh_id,
        ..VaultEntry::new(EntryKind::Password(Secret::new("fresh".to_owned())))
    });

    let preview = ImportPreview::new(bundle, &linked.install.target()).expect("preview");
    let item = link_item(&linked);
    let mut resolutions = Resolutions::new();
    resolutions.set(item, ConflictResolution::Overwrite);
    let report = preview
        .apply(&resolutions, &mut linked.install.target())
        .expect("import");

    assert_eq!(report.kind_conflicts, [item]);
    assert!(report.skipped.contains(&item));
    assert!(!report.overwritten.contains(&item));
    assert!(report.added.contains(&ItemRef {
        kind: ItemKind::Credential,
        id: fresh_id.0,
    }));
    assert!(matches!(
        linked.install.vault.entry_origin(linked.link),
        Ok(EntryOrigin::External(_))
    ));
    assert!(linked.install.vault.get_entry(fresh_id).is_ok());
}

#[test]
fn an_imported_bitwarden_source_loses_its_executable_and_custom_data_dir() {
    let linked = linked(database());
    let folder = linked.install.sources_folder();
    let mut bundle = bundle_of(&linked, &folder);
    bundle.entities.credential_sources[0].kind = SourceKind::BitwardenCli {
        executable: Some(std::env::temp_dir().join("evil-bw")),
        data_dir: BitwardenDataDir::Custom(std::env::temp_dir().join("bw-data")),
    };

    let mut target = Install::new();
    let target_folder = target.sources_folder();
    let preview = ImportPreview::new(
        bundle,
        &target.target().with_credential_sources(&target_folder),
    )
    .expect("preview");
    let report = preview
        .apply(
            &Resolutions::default(),
            &mut target.target().with_credential_sources(&target_folder),
        )
        .expect("import");

    assert_eq!(report.sources_added, [linked.config.id]);
    let imported = target.sources();
    let config = imported.get(linked.config.id).expect("source imported");
    assert_eq!(
        config.kind,
        SourceKind::BitwardenCli {
            executable: None,
            data_dir: BitwardenDataDir::Isolated,
        }
    );
    assert_eq!(config.unlock, SourceUnlock::Ask);
}

#[test]
fn a_keepass_source_on_a_network_path_is_reported_and_not_stored() {
    for (database, key_file) in [
        (r"\\server\share\work.kdbx", None),
        ("//server/share/work.kdbx", None),
        ("/safe/work.kdbx", Some(r"\\server\share\work.key")),
    ] {
        let linked = linked(self::database());
        let folder = linked.install.sources_folder();
        let mut bundle = bundle_of(&linked, &folder);
        bundle.entities.credential_sources[0].kind = SourceKind::KeePass {
            database: PathBuf::from(database),
            key_file: key_file.map(PathBuf::from),
        };

        let mut target = Install::new();
        let target_folder = target.sources_folder();
        let preview = ImportPreview::new(
            bundle,
            &target.target().with_credential_sources(&target_folder),
        )
        .expect("preview");
        let report = preview
            .apply(
                &Resolutions::default(),
                &mut target.target().with_credential_sources(&target_folder),
            )
            .expect("import");

        assert_eq!(report.sources_unusable, [linked.config.id], "{database}");
        assert!(target.sources().sources.is_empty());
    }
}

#[test]
fn links_need_distinct_ids_and_sources_a_name() {
    let linked = linked(database());
    let folder = linked.install.sources_folder();
    let mut bundle = bundle_of(&linked, &folder);
    bundle.validate().expect("valid");

    let twin = bundle.entities.links[0].clone();
    bundle.entities.links.push(twin);
    assert!(matches!(
        bundle.validate(),
        Err(ImportError::DuplicateId(_))
    ));
    bundle.entities.links.pop();

    bundle.entities.credential_sources[0].name = " ".into();
    assert!(matches!(bundle.validate(), Err(ImportError::Invalid(_))));
}

#[test]
fn a_payload_with_a_link_decodes_and_a_bad_link_field_is_malformed() {
    let linked = linked(database());
    let folder = linked.install.sources_folder();
    let bundle = bundle_of(&linked, &folder);
    let payload = bundle.to_payload().expect("payload");

    let decoded = ImportBundle::from_payload(&payload).expect("decodes");
    assert_eq!(decoded.entities.links, bundle.entities.links);

    // After the credential id come its kind byte, the field length and the field itself:
    // source id 16, item id 16, expected kind.
    let at = payload
        .windows(16)
        .position(|window| window == linked.link.0.as_bytes())
        .expect("id")
        + 16;
    assert_eq!(payload[at], 4);
    let mut bad = payload.to_vec();
    bad[at + 1 + 4 + 32] = 9;
    assert!(matches!(
        ImportBundle::from_payload(&bad),
        Err(ImportError::Malformed(_))
    ));
}

/// The portable fixture: fixed ids and a source without paths, so it validates on every system.
fn fixture_bundle() -> ImportBundle {
    let source = Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888);
    let link = LinkEntry {
        id: CredentialRef(Uuid::from_u128(0xaaaa_0000_0000_0000_0000_0000_0000_0001)),
        link: ExternalLink {
            source: SourceId(source),
            item: Uuid::from_u128(0xbbbb_0000_0000_0000_0000_0000_0000_0002),
            expects: ExternalKind::Password,
        },
        label: Some(LINK_LABEL.to_owned()),
        username: Some(Secret::new(LINK_USERNAME.to_owned())),
        tags: vec!["db".into(), "prod".into()],
        host: None,
        fields: Vec::new(),
    };
    let mut bundle = ImportBundle::default();
    bundle.entities.links.push(PortableLink { entry: link });
    bundle.entities.credential_sources.push(PortableSource {
        id: source,
        name: "Team vault".into(),
        kind: SourceKind::BitwardenCli {
            executable: None,
            data_dir: Default::default(),
        },
    });
    bundle.credentials.push(VaultEntry {
        id: CredentialRef(Uuid::from_u128(0xcccc_0000_0000_0000_0000_0000_0000_0003)),
        kind: EntryKind::Password(Secret::new("local-password".to_owned())),
        label: None,
        username: None,
        tags: Vec::new(),
        host: None,
        fields: Vec::new(),
    });
    bundle
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/native/links.txexport")
}

/// Rewrites the links fixture and fuzz seeds; run by hand after a format change.
#[test]
#[ignore = "regenerates tests/fixtures/native/links.txexport and fuzz/corpus/import_native/links.*"]
fn regenerate_the_links_fixture_and_fuzz_seeds() {
    let bundle = fixture_bundle();
    let file = bundle
        .seal_with(&passphrase(PASSPHRASE), FAST)
        .expect("seal");
    std::fs::write(fixture_path(), &file).expect("write fixture");
    let dir = super::fuzz_seeds::corpus_dir();
    std::fs::write(dir.join(format!("{SEED_NAME}.envelope")), &file).expect("write envelope");
    std::fs::write(
        dir.join(format!("{SEED_NAME}.payload")),
        &*bundle.to_payload().expect("payload"),
    )
    .expect("write payload");
}

#[test]
fn the_links_fixture_opens_as_a_version_2_file_with_a_link_and_a_source() {
    let bytes = std::fs::read(fixture_path()).expect("fixture");
    assert_eq!(bytes[VERSION_AT..VERSION_AT + 2], 2u16.to_be_bytes());

    let bundle = NativeImporter::new(passphrase(PASSPHRASE))
        .parse(&bytes)
        .expect("fixture opens");
    let expected = fixture_bundle();

    assert_eq!(bundle.entities.links, expected.entities.links);
    assert_eq!(
        bundle.entities.credential_sources,
        expected.entities.credential_sources
    );
    assert_eq!(bundle.credentials.len(), 1);
    bundle.validate().expect("valid");
}

#[test]
fn the_links_fuzz_seed_decodes_to_the_fixture() {
    let payload =
        std::fs::read(super::fuzz_seeds::corpus_dir().join(format!("{SEED_NAME}.payload")))
            .expect("payload seed");
    let bundle = ImportBundle::from_payload(&payload).expect("decodes");
    assert_eq!(bundle.entities.links, fixture_bundle().entities.links);
    assert_eq!(bundle.entities.credential_sources.len(), 1);
}
