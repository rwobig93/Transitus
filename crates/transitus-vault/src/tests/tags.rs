//! Entry tags: the sealed list of session tags an entry is applied by.

use transitus_core::model::TagError;

use super::*;
use crate::EntryTags;

const TAG_SENTINEL: &str = "TAG-SENTINEL-5c21d0";

fn tags(list: &[&str]) -> Vec<String> {
    list.iter().map(|tag| (*tag).to_owned()).collect()
}

fn record_of(dir: &Path, id: CredentialRef) -> EntryRecord {
    TypedStore::<EntryRecord>::open(dir, 0)
        .expect("store")
        .load(id)
        .expect("load")
        .into_value()
}

fn file_text(dir: &Path, id: CredentialRef) -> String {
    fs::read_to_string(entry_file(dir, id)).expect("read")
}

#[test]
fn entry_tags_follow_the_session_tag_rules() {
    assert_eq!(
        EntryTags::parse([" lab ", "Core", "lab"]).expect("valid"),
        tags(&["Core", "lab"])
    );
    for (bad, error) in [
        ("a,b", TagError::Comma),
        ("a\nb", TagError::Control),
        ("  ", TagError::Empty),
    ] {
        assert!(matches!(
            password_entry("pw").with_tags([bad]),
            Err(VaultError::InvalidTags(found)) if found == error
        ));
    }
}

#[test]
fn tags_are_sealed_read_back_and_never_written_in_clear_text() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("pw")
        .with_label("lab key")
        .expect("label")
        .with_tags([TAG_SENTINEL, "lab"])
        .expect("tags");
    vault.put_entry(&entry).expect("put");

    let text = file_text(dir.path(), entry.id);
    assert!(!text.contains(TAG_SENTINEL), "{text}");
    assert!(text.contains("[tags]"), "{text}");
    let loaded = vault.get_entry(entry.id).expect("get").into_value();
    assert_eq!(loaded.tags, entry.tags);
    let summaries = vault.list_summaries().expect("summaries");
    assert_eq!(summaries[0].tags, entry.tags);
    assert!(!format!("{:?}", summaries[0]).contains(TAG_SENTINEL));
}

#[test]
fn an_untagged_entry_stays_at_schema_1_and_a_tagged_one_is_written_at_2() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("pw").with_label("plain").expect("label");
    vault.put_entry(&entry).expect("put");
    assert_eq!(record_of(dir.path(), entry.id).stored_version(), 1);
    assert!(file_text(dir.path(), entry.id).contains("schema_version = 1\n"));
    let secret = file_text(dir.path(), entry.id);
    let secret = secret
        .split("[label]")
        .next()
        .expect("secret part")
        .to_owned();

    vault.set_tags(entry.id, &tags(&["lab"])).expect("tag");
    assert_eq!(record_of(dir.path(), entry.id).stored_version(), 2);
    assert!(
        file_text(dir.path(), entry.id)
            .replace("schema_version = 2", "schema_version = 1")
            .starts_with(&secret),
        "only the tags blob and the version change"
    );
    assert_eq!(
        vault.get_entry(entry.id).expect("get").into_value().tags,
        tags(&["lab"])
    );

    vault.set_tags(entry.id, &[]).expect("untag");
    assert_eq!(record_of(dir.path(), entry.id).stored_version(), 1);
    assert!(!file_text(dir.path(), entry.id).contains("[tags]"));
}

#[test]
fn a_tagged_entry_survives_a_key_rotation_and_a_details_change() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("pw").with_tags(["lab"]).expect("tags");
    vault.put_entry(&entry).expect("put");

    vault
        .set_details_and_tags(
            entry.id,
            Some("named"),
            Some("alice"),
            &tags(&["lab", "prod"]),
        )
        .expect("details");
    vault
        .rotate_dek(&[&password_kek("master")])
        .expect("rotate");

    let loaded = vault.get_entry(entry.id).expect("get").into_value();
    assert_eq!(loaded.tags, tags(&["lab", "prod"]));
    assert_eq!(loaded.label.as_deref(), Some("named"));
    assert_eq!(password_of(&loaded), "pw");
}

#[test]
fn the_tags_blob_opens_only_as_its_own_entry_tags() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("pw")
        .with_label("named")
        .expect("label")
        .with_tags(["lab"])
        .expect("tags");
    vault.put_entry(&entry).expect("put");
    let mut record = record_of(dir.path(), entry.id);
    let label = record.label_mut().expect("label").clone();
    *record.tags_mut().expect("tags") = label;

    let dek = vault.unlocked().expect("unlocked").current();
    assert!(XChaChaEntryCipher.decrypt_tags(dek, &record).is_err());
    let opened = XChaChaEntryCipher
        .decrypt(dek, &record)
        .expect("the secret still opens");
    assert!(opened.tags.is_empty());
}

#[test]
fn tag_credentials_are_unknown_until_unlocked_and_remembered_after_a_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tagged = password_entry("pw")
        .with_label("lab key")
        .expect("label")
        .with_tags(["lab"])
        .expect("tags");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    vault.put_entry(&tagged).expect("put");
    vault.put_entry(&password_entry("untagged")).expect("put");
    drop(vault);

    let mut vault = Vault::open(dir.path()).expect("open");
    assert!(!vault.tag_credentials().expect("tags").is_known());
    vault.unlock(&password_kek("master")).expect("unlock");
    vault.lock();

    let known = vault.tag_credentials().expect("tags");
    let listed: Vec<_> = known.iter().cloned().collect();
    assert_eq!(listed.len(), 1, "an untagged entry is not listed");
    assert_eq!(listed[0].id, tagged.id);
    assert_eq!(listed[0].label.as_deref(), Some("lab key"));
    assert_eq!(listed[0].tags, tags(&["lab"]));

    vault.unlock(&password_kek("master")).expect("unlock");
    vault.delete_entry(tagged.id).expect("delete");
    assert_eq!(vault.tag_credentials().expect("tags").iter().count(), 0);
}

#[test]
fn a_relocked_vault_lists_the_tags_as_last_written_for_suggestions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let first = password_entry("one").with_tags(["lab"]).expect("tags");
    let second = password_entry("two").with_tags(["old"]).expect("tags");
    vault.put_entry(&first).expect("put");
    vault.put_entry(&second).expect("put");
    vault
        .set_tags(second.id, &tags(&["prod", "edge"]))
        .expect("retag");
    vault.lock();

    let known = vault.tag_credentials().expect("tags");
    let mut listed: Vec<String> = known.iter().flat_map(|c| c.tags.clone()).collect();
    listed.sort();
    assert_eq!(listed, tags(&["edge", "lab", "prod"]));
}
