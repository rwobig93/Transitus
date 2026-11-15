//! Entry hosts and custom fields: non-secret details sealed next to an entry's secret.

use transitus_core::storage::{Migrator, StoredEntity};

use super::*;
use crate::header::Sealed;
use crate::{CustomField, EntryFields, EntryHost, EntrySummary, ExternalKind, ExternalLink};
use crate::{LinkEntry, SourceId};

const HOST_SENTINEL: &str = "host-sentinel-3d8e.lab";
const NAME_SENTINEL: &str = "FIELD-NAME-SENTINEL-61a2";
const VALUE_SENTINEL: &str = "FIELD-VALUE-SENTINEL-c04f";

fn fields() -> Vec<CustomField> {
    vec![
        CustomField::new(NAME_SENTINEL, VALUE_SENTINEL),
        CustomField::new("Notes", "line one\nline two\tend"),
    ]
}

fn detailed_entry() -> VaultEntry {
    password_entry("pw")
        .with_label("db admin")
        .expect("label")
        .with_host(HOST_SENTINEL)
        .expect("host")
        .with_fields(&fields())
        .expect("fields")
}

fn file_text(dir: &Path, id: CredentialRef) -> String {
    fs::read_to_string(entry_file(dir, id)).expect("read")
}

fn assert_sealed(dir: &Path) {
    for file in files_under(dir) {
        let bytes = fs::read(&file).expect("read");
        let text = String::from_utf8_lossy(&bytes);
        for clear in [HOST_SENTINEL, NAME_SENTINEL, VALUE_SENTINEL] {
            assert!(!text.contains(clear), "{clear} is in {}", file.display());
        }
    }
}

fn summary_of(vault: &Vault, id: CredentialRef) -> EntrySummary {
    vault
        .list_summaries()
        .expect("summaries")
        .into_iter()
        .find(|summary| summary.id == id)
        .expect("listed")
}

#[test]
fn field_names_must_be_present_unique_and_few_enough() {
    let parsed = EntryFields::parse(&[
        CustomField::new("  Port ", " 22 "),
        CustomField::new("empty value", ""),
    ])
    .expect("valid");
    assert_eq!(
        parsed,
        [
            CustomField::new("Port", " 22 "),
            CustomField::new("empty value", "")
        ]
    );

    let name = |name: &str| [CustomField::new(name, "v")];
    for (bad, problem) in [
        ("", "empty"),
        ("   ", "empty"),
        ("a\u{1b}b", "control character"),
    ] {
        assert!(matches!(
            EntryFields::parse(&name(bad)),
            Err(VaultError::InvalidFieldName(found)) if found == problem
        ));
    }
    let long = "n".repeat(EntryFields::MAX_NAME_CHARS + 1);
    assert!(matches!(
        EntryFields::parse(&name(&long)),
        Err(VaultError::InvalidFieldName("too long"))
    ));
    assert!(matches!(
        EntryFields::parse(&[
            CustomField::new("Site", "a"),
            CustomField::new(" site", "b")
        ]),
        Err(VaultError::InvalidFieldName("used twice"))
    ));

    let many: Vec<_> = (0..=EntryFields::MAX_FIELDS)
        .map(|i| CustomField::new(format!("f{i}"), "v"))
        .collect();
    assert!(EntryFields::parse(&many[..EntryFields::MAX_FIELDS]).is_ok());
    assert!(matches!(
        EntryFields::parse(&many),
        Err(VaultError::TooManyFields)
    ));
    assert!(matches!(
        password_entry("pw").with_fields(&many),
        Err(VaultError::TooManyFields)
    ));
}

#[test]
fn field_values_and_hosts_are_checked() {
    let value = |value: &str| [CustomField::new("name", value)];
    assert!(EntryFields::parse(&value(&"v".repeat(EntryFields::MAX_VALUE_CHARS))).is_ok());
    assert!(matches!(
        EntryFields::parse(&value(&"v".repeat(EntryFields::MAX_VALUE_CHARS + 1))),
        Err(VaultError::InvalidFieldValue("too long"))
    ));
    assert!(matches!(
        EntryFields::parse(&value("a\u{1b}[2Jb")),
        Err(VaultError::InvalidFieldValue("control character"))
    ));

    assert_eq!(EntryHost::parse(" db.lab ").expect("host"), "db.lab");
    let long = "h".repeat(EntryHost::MAX_CHARS + 1);
    for bad in ["", "a\nb", long.as_str()] {
        assert!(matches!(
            password_entry("pw").with_host(bad),
            Err(VaultError::InvalidHost(_))
        ));
    }
}

#[test]
fn host_and_fields_survive_put_listing_reopen_and_rotation_sealed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = detailed_entry();
    vault.put_entry(&entry).expect("put");

    let summary = summary_of(&vault, entry.id);
    assert_eq!(summary.host.as_deref(), Some(HOST_SENTINEL));
    assert_eq!(summary.fields, fields());
    assert_sealed(dir.path());

    drop(vault);
    let mut vault = Vault::open(dir.path()).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");
    let loaded = vault.get_entry(entry.id).expect("get").into_value();
    assert_eq!(loaded.host.as_deref(), Some(HOST_SENTINEL));
    assert_eq!(loaded.fields, fields());

    let before = file_text(dir.path(), entry.id);
    vault
        .rotate_dek(&[&password_kek("master")])
        .expect("rotate");
    assert_ne!(file_text(dir.path(), entry.id), before, "re-sealed");
    let loaded = vault.get_entry(entry.id).expect("get").into_value();
    assert_eq!(loaded.host.as_deref(), Some(HOST_SENTINEL));
    assert_eq!(loaded.fields, fields());
    assert_eq!(password_of(&loaded), "pw");
    assert_eq!(summary_of(&vault, entry.id).fields, fields());
    assert_sealed(dir.path());
}

#[test]
fn records_without_host_or_fields_keep_their_version_and_with_them_are_written_at_4() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let plain = password_entry("pw").with_label("plain").expect("label");
    let tagged = password_entry("pw").with_tags(["lab"]).expect("tags");
    let link = LinkEntry::new(ExternalLink {
        source: SourceId(Uuid::new_v4()),
        item: Uuid::new_v4(),
        expects: ExternalKind::Password,
    });
    vault.put_entry(&plain).expect("put");
    vault.put_entry(&tagged).expect("put");
    vault.put_link(&link).expect("put link");
    for (id, version) in [(plain.id, 1), (tagged.id, 2), (link.id, 3)] {
        let text = file_text(dir.path(), id);
        assert!(
            text.starts_with(&format!("schema_version = {version}\n")),
            "{text}"
        );
        assert!(
            !text.contains("[host]") && !text.contains("[fields]"),
            "{text}"
        );
    }

    for (id, version) in [(plain.id, 1), (tagged.id, 2), (link.id, 3)] {
        let before = file_text(dir.path(), id);
        vault
            .set_host_and_fields(id, Some(HOST_SENTINEL), &fields())
            .expect("set");
        let text = file_text(dir.path(), id);
        assert!(text.starts_with("schema_version = 4\n"), "{text}");
        assert!(
            text.contains("[host]") && text.contains("[fields]"),
            "{text}"
        );
        let unchanged = before.replacen(
            &format!("schema_version = {version}\n"),
            "schema_version = 4\n",
            1,
        );
        assert!(
            text.starts_with(unchanged.trim_end()),
            "only the version and the new blobs change"
        );

        vault
            .set_host_and_fields(id, None, &fields())
            .expect("fields only");
        assert!(file_text(dir.path(), id).starts_with("schema_version = 4\n"));
        vault.set_host_and_fields(id, None, &[]).expect("clear");
        assert_eq!(
            file_text(dir.path(), id),
            before,
            "back to the bytes it had"
        );
    }
    assert_eq!(
        summary_of(&vault, link.id).source,
        Some(link.link.source),
        "a link stays a link"
    );
}

#[test]
fn details_and_tags_changes_keep_the_host_and_fields() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = detailed_entry();
    vault.put_entry(&entry).expect("put");

    vault
        .set_details_and_tags(
            entry.id,
            Some("renamed"),
            Some("alice"),
            &["lab".to_owned()],
        )
        .expect("details");

    let summary = summary_of(&vault, entry.id);
    assert_eq!(summary.label.as_deref(), Some("renamed"));
    assert_eq!(summary.host.as_deref(), Some(HOST_SENTINEL));
    assert_eq!(summary.fields, fields());
    assert!(file_text(dir.path(), entry.id).starts_with("schema_version = 4\n"));
}

#[test]
fn an_invalid_host_or_field_changes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = detailed_entry();
    vault.put_entry(&entry).expect("put");
    let before = file_text(dir.path(), entry.id);

    assert!(matches!(
        vault.set_host_and_fields(entry.id, Some(" "), &[]),
        Err(VaultError::InvalidHost(_))
    ));
    let twice = [CustomField::new("a", "1"), CustomField::new("A", "2")];
    assert!(matches!(
        vault.set_host_and_fields(entry.id, None, &twice),
        Err(VaultError::InvalidFieldName("used twice"))
    ));
    let mut unchecked = password_entry("pw");
    unchecked.fields = twice.to_vec();
    assert!(matches!(
        vault.put_entry(&unchecked),
        Err(VaultError::InvalidFieldName("used twice"))
    ));

    assert_eq!(file_text(dir.path(), entry.id), before);
    assert!(!entry_file(dir.path(), unchecked.id).exists());
}

/// The host and fields blobs are sealed under their own purposes and bound to their entry, so
/// neither opens as the other or as another entry's, and a damaged one does not cost the entry.
#[test]
fn the_host_and_fields_blobs_open_only_as_themselves() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = detailed_entry();
    let other = password_entry("other");
    vault.put_entry(&other).expect("put");
    vault.put_entry(&entry).expect("put");
    let record = || {
        TypedStore::<EntryRecord>::open(dir.path(), 0)
            .expect("store")
            .load(entry.id)
            .expect("load")
            .into_value()
    };
    let dek = vault.unlocked().expect("unlocked").current();

    let mut swapped = record();
    let host = swapped.host_mut().clone();
    *swapped.host_mut() = swapped.fields_mut().clone();
    *swapped.fields_mut() = host;
    assert!(XChaChaEntryCipher.decrypt_host(dek, &swapped).is_err());
    assert!(XChaChaEntryCipher.decrypt_fields(dek, &swapped).is_err());
    let opened = XChaChaEntryCipher
        .decrypt(dek, &swapped)
        .expect("the secret still opens");
    assert_eq!(opened.host, None);
    assert!(opened.fields.is_empty());
    assert_eq!(opened.label.as_deref(), Some("db admin"));

    let mut moved = TypedStore::<EntryRecord>::open(dir.path(), 0)
        .expect("store")
        .load(other.id)
        .expect("load")
        .into_value();
    *moved.host_mut() = record().host_mut().clone();
    *moved.fields_mut() = record().fields_mut().clone();
    assert!(matches!(
        XChaChaEntryCipher.decrypt_host(dek, &moved),
        Err(VaultError::EntryIdMismatch)
    ));
    assert!(matches!(
        XChaChaEntryCipher.decrypt_fields(dek, &moved),
        Err(VaultError::EntryIdMismatch)
    ));
}

/// An entry record as builds before hosts and custom fields read it (schema 3).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreFieldsRecord {
    schema_version: u32,
    id: CredentialRef,
    sealed: Sealed,
    #[serde(default)]
    label: Option<Sealed>,
    #[serde(default)]
    username: Option<Sealed>,
    #[serde(default)]
    tags: Option<Sealed>,
    #[serde(default)]
    external: Option<Sealed>,
}

impl Versioned for PreFieldsRecord {
    const SCHEMA_VERSION: u32 = 3;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl StoredEntity for PreFieldsRecord {
    type Id = CredentialRef;
    const KIND_DIR: &'static str = "entries";

    fn id(&self) -> Self::Id {
        self.id
    }

    fn id_uuid(id: Self::Id) -> Uuid {
        id.0
    }

    fn id_from_uuid(uuid: Uuid) -> Self::Id {
        CredentialRef(uuid)
    }

    fn migrator() -> Migrator<Self> {
        Migrator::new().register(1, Ok).register(2, Ok)
    }
}

/// Older builds keep reading every record without a host or custom fields and refuse one with
/// them instead of reading it with them dropped.
#[test]
fn builds_before_custom_fields_read_records_without_them_and_refuse_the_rest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let plain = password_entry("pw").with_tags(["lab"]).expect("tags");
    let detailed = detailed_entry();
    let host_only = password_entry("pw").with_host("db.lab").expect("host");
    for entry in [&plain, &detailed, &host_only] {
        vault.put_entry(entry).expect("put");
    }
    let old_entries = TypedStore::<PreFieldsRecord>::open(dir.path(), 0).expect("store");

    assert!(old_entries.load(plain.id).is_ok());
    assert!(old_entries.load(detailed.id).is_err());
    assert!(old_entries.load(host_only.id).is_err());
    vault
        .set_host_and_fields(host_only.id, None, &[])
        .expect("clear");
    assert!(old_entries.load(host_only.id).is_ok());
}
