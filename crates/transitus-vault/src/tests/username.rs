//! Entry usernames: the optional encrypted account name kept next to an entry's secret.

use transitus_core::storage::{Loaded, StoredEntity};

use super::*;
use crate::{EntrySummary, EntryUsername};

const USERNAME_SENTINEL: &str = "USERNAME-SENTINEL-9e41b7";

/// The `[sealed]` table of an entry file: everything before the optional metadata tables.
fn secret_part(dir: &Path, id: CredentialRef) -> String {
    let text = fs::read_to_string(entry_file(dir, id)).expect("read");
    let end = ["[label]", "[username]"]
        .iter()
        .filter_map(|table| text.find(table))
        .min()
        .unwrap_or(text.len());
    text[..end].trim_end().to_owned()
}

/// The `[username]` table of an entry file, if it has one (it is written last).
fn username_part(dir: &Path, id: CredentialRef) -> Option<String> {
    let text = fs::read_to_string(entry_file(dir, id)).expect("read");
    text.split_once("[username]")
        .map(|(_, rest)| rest.to_owned())
}

fn unlocked_vault(dir: &Path) -> Vault {
    let mut vault = Vault::open(dir).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");
    vault
}

fn username_of(entry: &VaultEntry) -> Option<&str> {
    entry
        .username
        .as_ref()
        .map(|username| username.expose_secret().as_str())
}

fn sorted(mut summaries: Vec<EntrySummary>) -> Vec<EntrySummary> {
    summaries.sort_by_key(|summary| summary.id.0);
    summaries
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

#[test]
fn username_rules_trim_and_refuse_unusable_usernames() {
    assert_eq!(
        EntryUsername::parse("  alice@corp  ").expect("trimmed"),
        "alice@corp"
    );
    assert!(EntryUsername::parse(&"é".repeat(EntryUsername::MAX_CHARS)).is_ok());
    for bad in [
        "",
        "   ",
        "two\nlines",
        "nul\u{0}",
        "tab\there",
        &"x".repeat(EntryUsername::MAX_CHARS + 1),
    ] {
        assert!(
            matches!(
                EntryUsername::parse(bad),
                Err(VaultError::InvalidUsername(_))
            ),
            "{bad:?}"
        );
    }
    assert!(matches!(
        password_entry("pw").with_username("bad\nname"),
        Err(VaultError::InvalidUsername(_))
    ));
}

#[test]
fn a_username_round_trips_and_is_stored_only_encrypted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("pw")
        .with_label("prod")
        .expect("label")
        .with_username(&format!("  {USERNAME_SENTINEL}  "))
        .expect("username");
    vault.put_entry(&entry).expect("put");
    drop(vault);
    let vault = unlocked_vault(dir.path());

    let loaded = vault.get_entry(entry.id).expect("get");
    assert_eq!(loaded.value().id, entry.id);
    assert_eq!(password_of(loaded.value()), "pw");
    assert_eq!(loaded.value().label.as_deref(), Some("prod"));
    assert_eq!(username_of(loaded.value()), Some(USERNAME_SENTINEL));
    assert_eq!(
        vault.list_summaries().expect("summaries"),
        vec![EntrySummary {
            id: entry.id,
            label: Some("prod".to_owned()),
            username: Some(USERNAME_SENTINEL.to_owned()),
            tags: Vec::new(),
            host: None,
            fields: Vec::new(),
            source: None,
        }]
    );
    assert!(username_part(dir.path(), entry.id).is_some());
    for file in files_under(dir.path()) {
        assert!(
            !contains(&fs::read(&file).expect("read"), USERNAME_SENTINEL),
            "{} contains a plaintext username",
            file.display()
        );
    }
    let store = TypedStore::<EntryRecord>::open(dir.path(), 5).expect("store");
    let mut record = store.load(entry.id).expect("load").into_value();
    let ciphertext = record
        .username_mut()
        .expect("has a username")
        .raw_ciphertext();
    assert!(!contains(ciphertext, USERNAME_SENTINEL));
}

/// An entry without a username keeps the file shape of builds without usernames, and a
/// record written before usernames existed loads without one and can gain one.
#[test]
fn an_entry_without_a_username_is_byte_identical_to_before() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("pw").with_label("name").expect("label");
    vault.put_entry(&entry).expect("put");
    let text = fs::read_to_string(entry_file(dir.path(), entry.id)).expect("read");
    assert!(!text.contains("username"), "{text}");
    assert!(matches!(
        label_era_view(dir.path(), entry.id),
        Some(Loaded::Fresh(_))
    ));

    let fixture = tempfile::tempdir().expect("tempdir");
    fs::write(fixture.path().join(crate::VAULT_FILE), FIXTURE_VAULT).expect("write");
    fs::create_dir_all(fixture.path().join("entries")).expect("mkdir");
    let id = CredentialRef(Uuid::parse_str(FIXTURE_ENTRY_ID).expect("uuid"));
    fs::write(entry_file(fixture.path(), id), FIXTURE_ENTRY).expect("write");
    let mut vault = unlocked_vault(fixture.path());

    let loaded = vault.get_entry(id).expect("get");
    assert_eq!(password_of(loaded.value()), "fixture-secret");
    assert_eq!(username_of(loaded.value()), None);
    assert_eq!(vault.username(id).expect("username"), None);
    let secret = secret_part(fixture.path(), id);

    vault.set_username(id, Some("fixture user")).expect("set");
    assert_eq!(
        vault.username(id).expect("username").as_deref(),
        Some("fixture user")
    );
    assert_eq!(secret_part(fixture.path(), id), secret);
}

/// The single connect-time reader opens the username blob only: the instrumented cipher
/// never sees a secret decrypt.
#[test]
fn username_reads_the_username_without_decrypting_the_secret() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut writer = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let named = password_entry("pw")
        .with_username("alice")
        .expect("username");
    let plain = password_entry("pw");
    writer.put_entry(&named).expect("put");
    writer.put_entry(&plain).expect("put");
    drop(writer);
    let counter = CountingCipher::default();
    let mut vault = Vault::open(dir.path())
        .expect("open")
        .with_cipher(Box::new(counter.clone()));
    assert!(matches!(vault.username(named.id), Err(VaultError::Locked)));
    assert!(matches!(vault.list_summaries(), Err(VaultError::Locked)));
    vault.unlock(&password_kek("master")).expect("unlock");

    assert_eq!(
        vault.username(named.id).expect("username").as_deref(),
        Some("alice")
    );
    assert_eq!(vault.username(plain.id).expect("username"), None);
    assert!(matches!(
        vault.username(CredentialRef::random()),
        Err(VaultError::EntryNotFound(_))
    ));
    let summaries = vault.list_summaries().expect("summaries");
    assert_eq!(
        sorted(summaries),
        sorted(vec![
            EntrySummary {
                id: named.id,
                label: None,
                username: Some("alice".to_owned()),
                tags: Vec::new(),
                host: None,
                fields: Vec::new(),
                source: None,
            },
            EntrySummary {
                id: plain.id,
                label: None,
                username: None,
                tags: Vec::new(),
                host: None,
                fields: Vec::new(),
                source: None,
            },
        ])
    );
    assert!(
        counter.decrypted().is_empty(),
        "no secret may be decrypted to read a username"
    );

    vault.lock();
    assert!(matches!(vault.username(named.id), Err(VaultError::Locked)));
}

#[test]
fn set_username_and_set_details_re_seal_only_the_metadata_blobs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("pw");
    vault.put_entry(&entry).expect("put");
    let secret = secret_part(dir.path(), entry.id);

    vault.set_username(entry.id, Some("first")).expect("set");
    let first = username_part(dir.path(), entry.id).expect("username blob");
    assert_eq!(secret_part(dir.path(), entry.id), secret);

    vault
        .set_details(entry.id, Some("both"), Some("second"))
        .expect("set details");
    assert_ne!(
        username_part(dir.path(), entry.id).expect("username blob"),
        first
    );
    assert_eq!(secret_part(dir.path(), entry.id), secret);
    let loaded = vault.get_entry(entry.id).expect("get");
    assert_eq!(loaded.value().label.as_deref(), Some("both"));
    assert_eq!(username_of(loaded.value()), Some("second"));
    assert_eq!(password_of(loaded.value()), "pw");
    assert_eq!(entry_backups(dir.path()), 2, "one write per change");

    vault
        .set_details(entry.id, Some("both"), None)
        .expect("clear");
    assert_eq!(username_part(dir.path(), entry.id), None);
    assert_eq!(secret_part(dir.path(), entry.id), secret);
    assert_eq!(vault.username(entry.id).expect("username"), None);

    let before = fs::read(entry_file(dir.path(), entry.id)).expect("read");
    assert!(matches!(
        vault.set_details(entry.id, Some("renamed"), Some("bad\nname")),
        Err(VaultError::InvalidUsername(_))
    ));
    assert_eq!(
        fs::read(entry_file(dir.path(), entry.id)).expect("read"),
        before,
        "a refused username writes nothing, not even the label"
    );
    assert!(matches!(
        vault.set_username(CredentialRef::random(), Some("x")),
        Err(VaultError::EntryNotFound(_))
    ));
    vault.lock();
    assert!(matches!(
        vault.set_details(entry.id, None, Some("x")),
        Err(VaultError::Locked)
    ));
}

#[test]
fn a_username_change_during_an_unfinished_rotation_is_refused_and_rotation_keeps_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, password, unattended, expected) = two_slot_vault(dir.path(), 2);
    let id = expected[0].0;
    vault.set_username(id, Some("alice")).expect("set");
    let crash = vault.rotate_dek_with(&[&password, &unattended], &mut |step| match step {
        Step::Prepared => Err(io::Error::other("simulated crash").into()),
        _ => Ok(()),
    });
    assert!(crash.is_err());
    let mut reopened = Vault::open(dir.path()).expect("open");
    reopened.unlock(&unattended).expect("unlock");
    let before = fs::read(entry_file(dir.path(), id)).expect("read");

    assert!(matches!(
        reopened.set_username(id, Some("late")),
        Err(VaultError::RotationPending)
    ));
    assert!(matches!(
        reopened.set_details(id, Some("late"), Some("late")),
        Err(VaultError::RotationPending)
    ));
    assert_eq!(fs::read(entry_file(dir.path(), id)).expect("read"), before);
    assert_eq!(
        reopened
            .username(id)
            .expect("readable mid-rotation")
            .as_deref(),
        Some("alice")
    );

    reopened
        .rotate_dek(&[&password, &unattended])
        .expect("finish");
    let rotated = unlocked_vault(dir.path());
    let loaded = rotated.get_entry(id).expect("get");
    assert_eq!(username_of(loaded.value()), Some("alice"));
    assert_eq!(
        rotated.username(id).expect("username").as_deref(),
        Some("alice")
    );
    assert_eq!(rotated.username(expected[1].0).expect("username"), None);
}

/// A username blob that cannot be read costs the username only.
#[test]
fn a_damaged_username_costs_only_the_username() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut writer = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("pw")
        .with_username("alice")
        .expect("username");
    writer.put_entry(&entry).expect("put");
    drop(writer);
    let store = TypedStore::<EntryRecord>::open(dir.path(), 5).expect("store");
    let mut damaged = store.load(entry.id).expect("load").into_value();
    *damaged
        .username_mut()
        .expect("username")
        .raw_header_mut()
        .last_mut()
        .expect("byte") ^= 1;
    store.save(&damaged).expect("save");

    let vault = unlocked_vault(dir.path());
    let loaded = vault
        .get_entry(entry.id)
        .expect("the secret still decrypts");
    assert_eq!(password_of(loaded.value()), "pw");
    assert_eq!(username_of(loaded.value()), None);
    assert_eq!(vault.username(entry.id).expect("username"), None);
    assert_eq!(vault.list_summaries().expect("summaries")[0].username, None);
}

/// The `entries/<id>.toml` shape of builds with labels but without usernames.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LabelEraEntryRecord {
    schema_version: u32,
    id: CredentialRef,
    sealed: crate::header::Sealed,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<crate::header::Sealed>,
}

impl Versioned for LabelEraEntryRecord {
    const SCHEMA_VERSION: u32 = 1;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl StoredEntity for LabelEraEntryRecord {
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
}

/// How a build without usernames loads an entry file.
fn label_era_view(dir: &Path, id: CredentialRef) -> Option<Loaded<LabelEraEntryRecord>> {
    let store = TypedStore::<LabelEraEntryRecord>::open(dir, 5).expect("store");
    match store.load(id) {
        Ok(loaded) => Some(loaded),
        Err(LoadError::CorruptNoBackup { .. }) => None,
        Err(err) => panic!("unexpected error {err}"),
    }
}

/// Builds without usernames refuse a record that has one instead of dropping it on save.
#[test]
fn builds_without_usernames_refuse_records_that_have_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let named = password_entry("named")
        .with_username("alice")
        .expect("username");
    let later = password_entry("later");
    vault.put_entry(&named).expect("put");
    vault.put_entry(&later).expect("put");
    vault.set_username(later.id, Some("bob")).expect("set");

    assert!(label_era_view(dir.path(), named.id).is_none());
    assert!(matches!(
        label_era_view(dir.path(), later.id),
        Some(Loaded::FromBackup { .. })
    ));
}
