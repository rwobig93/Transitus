//! Entry labels: the encrypted display name kept next to an entry's secret.

use transitus_core::storage::{Loaded, StoredEntity};

use super::*;
use crate::EntryLabel;

const LABEL_SENTINEL: &str = "LABEL-SENTINEL-51c0d2";

fn labelled_entry(secret: &str, label: &str) -> VaultEntry {
    password_entry(secret).with_label(label).expect("label")
}

/// The `[sealed]` table of an entry file: everything before the optional `[label]` table.
fn secret_part(dir: &Path, id: CredentialRef) -> String {
    let text = fs::read_to_string(entry_file(dir, id)).expect("read");
    text.split("[label]")
        .next()
        .expect("split")
        .trim_end()
        .to_owned()
}

/// The `[label]` table of an entry file, if it has one.
fn label_part(dir: &Path, id: CredentialRef) -> Option<String> {
    let text = fs::read_to_string(entry_file(dir, id)).expect("read");
    text.split_once("[label]").map(|(_, rest)| rest.to_owned())
}

fn unlocked_vault(dir: &Path) -> Vault {
    let mut vault = Vault::open(dir).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");
    vault
}

fn sorted(
    mut labels: Vec<(CredentialRef, Option<String>)>,
) -> Vec<(CredentialRef, Option<String>)> {
    labels.sort_by_key(|(id, _)| id.0);
    labels
}

#[test]
fn label_rules_trim_and_refuse_unusable_labels() {
    assert_eq!(
        EntryLabel::parse("  prod bastion  ").expect("trimmed"),
        "prod bastion"
    );
    assert!(EntryLabel::parse(&"é".repeat(EntryLabel::MAX_CHARS)).is_ok());
    for bad in [
        "",
        "   ",
        "two\nlines",
        "bell\u{7}",
        "tab\there",
        &"x".repeat(EntryLabel::MAX_CHARS + 1),
    ] {
        assert!(
            matches!(EntryLabel::parse(bad), Err(VaultError::InvalidLabel(_))),
            "{bad:?}"
        );
    }

    assert_eq!(EntryLabel::lossy("a\tb\nc").as_deref(), Some("a b c"));
    assert_eq!(
        EntryLabel::lossy(&"y".repeat(500)).map(|label| label.chars().count()),
        Some(EntryLabel::MAX_CHARS)
    );
    assert_eq!(EntryLabel::lossy("\n \t"), None);
}

#[test]
fn a_label_round_trips_and_is_stored_only_encrypted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = labelled_entry("pw", &format!("  {LABEL_SENTINEL} key  "));
    vault.put_entry(&entry).expect("put");
    vault
        .set_label(entry.id, Some(&format!("{LABEL_SENTINEL} renamed")))
        .expect("relabel creates a backup");

    let loaded = vault.get_entry(entry.id).expect("get");
    assert_eq!(
        loaded.value().label.as_deref(),
        Some(&*format!("{LABEL_SENTINEL} renamed"))
    );
    assert_eq!(password_of(loaded.value()), "pw");
    assert!(entry_backups(dir.path()) >= 1);
    for file in files_under(dir.path()) {
        let bytes = fs::read(&file).expect("read");
        assert!(
            !bytes
                .windows(LABEL_SENTINEL.len())
                .any(|w| w == LABEL_SENTINEL.as_bytes()),
            "{} contains a plaintext label",
            file.display()
        );
    }
    let store = TypedStore::<EntryRecord>::open(dir.path(), 5).expect("store");
    let mut record = store.load(entry.id).expect("load").into_value();
    let ciphertext = record.label_mut().expect("has a label").raw_ciphertext();
    assert!(
        !ciphertext
            .windows(LABEL_SENTINEL.len())
            .any(|w| w == LABEL_SENTINEL.as_bytes())
    );
}

#[test]
fn an_invalid_label_is_refused_and_writes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let mut entry = password_entry("pw");
    entry.label = Some("bad\nlabel".to_owned());
    assert!(matches!(
        vault.put_entry(&entry),
        Err(VaultError::InvalidLabel(_))
    ));
    assert!(!entry_file(dir.path(), entry.id).exists());

    entry.label = None;
    vault.put_entry(&entry).expect("put");
    let before = fs::read(entry_file(dir.path(), entry.id)).expect("read");
    for bad in ["", &"z".repeat(EntryLabel::MAX_CHARS + 1)] {
        assert!(matches!(
            vault.set_label(entry.id, Some(bad)),
            Err(VaultError::InvalidLabel(_))
        ));
    }
    assert_eq!(
        fs::read(entry_file(dir.path(), entry.id)).expect("read"),
        before
    );
}

/// Listing 200 entries decrypts labels only: the instrumented cipher never sees a secret.
#[test]
fn list_labels_reads_every_label_without_decrypting_a_secret() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut writer = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let mut expected = Vec::new();
    for i in 0..200 {
        let mut entry = password_entry(&format!("secret-{i}"));
        if i % 2 == 0 {
            entry = entry.with_label(&format!("name {i}")).expect("label");
        }
        writer.put_entry(&entry).expect("put");
        expected.push((entry.id, entry.label.clone()));
    }
    drop(writer);
    let counter = CountingCipher::default();
    let mut vault = Vault::open(dir.path())
        .expect("open")
        .with_cipher(Box::new(counter.clone()));
    assert!(matches!(vault.list_labels(), Err(VaultError::Locked)));
    vault.unlock(&password_kek("master")).expect("unlock");

    let labels = vault.list_labels().expect("labels");

    assert_eq!(sorted(labels), sorted(expected));
    assert!(
        counter.decrypted().is_empty(),
        "no secret may be decrypted to list labels"
    );
}

#[test]
fn set_label_re_seals_only_the_label_blob() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("pw");
    vault.put_entry(&entry).expect("put");
    let secret = secret_part(dir.path(), entry.id);
    assert_eq!(label_part(dir.path(), entry.id), None);

    vault.set_label(entry.id, Some("first")).expect("set");
    let first = label_part(dir.path(), entry.id).expect("label blob");
    assert_eq!(secret_part(dir.path(), entry.id), secret);

    vault
        .set_label(entry.id, Some("second"))
        .expect("set again");
    assert_ne!(label_part(dir.path(), entry.id).expect("label blob"), first);
    assert_eq!(secret_part(dir.path(), entry.id), secret);
    let loaded = vault.get_entry(entry.id).expect("get");
    assert_eq!(loaded.value().label.as_deref(), Some("second"));
    assert_eq!(password_of(loaded.value()), "pw");

    vault.set_label(entry.id, None).expect("clear");
    assert_eq!(label_part(dir.path(), entry.id), None);
    assert_eq!(secret_part(dir.path(), entry.id), secret);
    assert_eq!(vault.get_entry(entry.id).expect("get").value().label, None);
    assert_eq!(entry_backups(dir.path()), 3, "every relabel keeps a backup");

    assert!(matches!(
        vault.set_label(CredentialRef::random(), Some("x")),
        Err(VaultError::EntryNotFound(_))
    ));
    vault.lock();
    assert!(matches!(
        vault.set_label(entry.id, Some("x")),
        Err(VaultError::Locked)
    ));
}

/// A record written before labels existed loads unlabelled, lists as unlabelled and takes a
/// label without touching its secret.
#[test]
fn a_record_written_before_labels_existed_loads_and_can_gain_a_label() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join(crate::VAULT_FILE), FIXTURE_VAULT).expect("write");
    fs::create_dir_all(dir.path().join("entries")).expect("mkdir");
    let id = CredentialRef(Uuid::parse_str(FIXTURE_ENTRY_ID).expect("uuid"));
    fs::write(entry_file(dir.path(), id), FIXTURE_ENTRY).expect("write");
    let mut vault = unlocked_vault(dir.path());

    assert_eq!(vault.get_entry(id).expect("get").value().label, None);
    assert_eq!(vault.list_labels().expect("labels"), vec![(id, None)]);
    let secret = secret_part(dir.path(), id);

    vault.set_label(id, Some("fixture name")).expect("set");

    let loaded = vault.get_entry(id).expect("get");
    assert_eq!(loaded.value().label.as_deref(), Some("fixture name"));
    assert_eq!(password_of(loaded.value()), "fixture-secret");
    assert_eq!(secret_part(dir.path(), id), secret);
}

/// A label that cannot be read costs the label only: the secret still decrypts and the
/// other entries keep theirs. Covers a flipped header byte and a label moved from another
/// entry (its header binds that entry's id).
#[test]
fn a_damaged_or_moved_label_costs_only_the_label() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut writer = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entries: Vec<_> = (0..3)
        .map(|i| labelled_entry(&format!("secret-{i}"), &format!("name {i}")))
        .collect();
    for entry in &entries {
        writer.put_entry(entry).expect("put");
    }
    drop(writer);
    let store = TypedStore::<EntryRecord>::open(dir.path(), 5).expect("store");
    let mut damaged = store.load(entries[0].id).expect("load").into_value();
    let header = damaged.label_mut().expect("label").raw_header_mut();
    *header.last_mut().expect("byte") ^= 1;
    store.save(&damaged).expect("save");
    let mut donor = store.load(entries[1].id).expect("load").into_value();
    let moved = donor.label_mut().expect("label").clone();
    let mut recipient = store.load(entries[2].id).expect("load").into_value();
    *recipient.label_mut().expect("label") = moved;
    store.save(&recipient).expect("save");

    let vault = unlocked_vault(dir.path());

    // Only the untouched entry in the middle keeps its label.
    let surviving = |i: usize, entry: &VaultEntry| entry.label.clone().filter(|_| i == 1);
    for (i, entry) in entries.iter().enumerate() {
        let loaded = vault
            .get_entry(entry.id)
            .expect("the secret still decrypts");
        assert!(!loaded.used_backup());
        assert_eq!(password_of(loaded.value()), format!("secret-{i}"));
        assert_eq!(loaded.value().label, surviving(i, entry));
    }
    let wanted = entries
        .iter()
        .enumerate()
        .map(|(i, entry)| (entry.id, surviving(i, entry)))
        .collect();
    assert_eq!(sorted(vault.list_labels().expect("labels")), sorted(wanted));
}

#[test]
fn a_label_set_during_an_unfinished_rotation_or_by_a_stale_process_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, password, unattended, expected) = two_slot_vault(dir.path(), 1);
    let id = expected[0].0;
    let mut stale = Vault::open(dir.path()).expect("open");
    stale.unlock(&password).expect("unlock");
    let crash = vault.rotate_dek_with(&[&password, &unattended], &mut |step| match step {
        Step::Prepared => Err(io::Error::other("simulated crash").into()),
        _ => Ok(()),
    });
    assert!(crash.is_err());
    let mut reopened = Vault::open(dir.path()).expect("open");
    reopened.unlock(&unattended).expect("unlock");
    let before = fs::read(entry_file(dir.path(), id)).expect("read");

    assert!(matches!(
        reopened.set_label(id, Some("late")),
        Err(VaultError::RotationPending)
    ));
    assert!(matches!(
        stale.set_label(id, Some("late")),
        Err(VaultError::KeyChanged)
    ));
    assert_eq!(fs::read(entry_file(dir.path(), id)).expect("read"), before);

    reopened
        .rotate_dek(&[&password, &unattended])
        .expect("finish");
    reopened.set_label(id, Some("on time")).expect("set");
    assert_eq!(
        reopened
            .get_entry(id)
            .expect("get")
            .value()
            .label
            .as_deref(),
        Some("on time")
    );
}

/// The `entries/<id>.toml` shape of builds without labels.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyEntryRecord {
    schema_version: u32,
    id: CredentialRef,
    sealed: crate::header::Sealed,
}

impl Versioned for LegacyEntryRecord {
    const SCHEMA_VERSION: u32 = 1;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl StoredEntity for LegacyEntryRecord {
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

/// How a build without labels loads an entry file: the file itself, an older backup in its
/// place, or not at all.
fn legacy_view(dir: &Path, id: CredentialRef) -> Option<Loaded<LegacyEntryRecord>> {
    let store = TypedStore::<LegacyEntryRecord>::open(dir, 5).expect("store");
    match store.load(id) {
        Ok(loaded) => Some(loaded),
        Err(LoadError::CorruptNoBackup { .. }) => None,
        Err(err) => panic!("unexpected error {err}"),
    }
}

/// Builds without labels refuse a record that has one (`deny_unknown_fields`) instead of
/// reading it with the label dropped and saving it back without; they still read every
/// unlabelled record. A relabelled entry falls back to its newest unlabelled backup, which
/// they report as stale.
#[test]
fn builds_without_labels_refuse_labelled_records_and_read_unlabelled_ones() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let plain = password_entry("plain");
    let named = labelled_entry("named", "has a name");
    let renamed = password_entry("renamed");
    for entry in [&plain, &named, &renamed] {
        vault.put_entry(entry).expect("put");
    }
    vault
        .set_label(renamed.id, Some("added later"))
        .expect("set");

    assert!(matches!(
        legacy_view(dir.path(), plain.id),
        Some(Loaded::Fresh(_))
    ));
    assert!(legacy_view(dir.path(), named.id).is_none());
    assert!(matches!(
        legacy_view(dir.path(), renamed.id),
        Some(Loaded::FromBackup { .. })
    ));
}
