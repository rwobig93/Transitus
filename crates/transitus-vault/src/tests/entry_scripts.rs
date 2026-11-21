//! The scripts allowed to read an entry: a sealed list kept with the entry through every write.

use transitus_core::model::ScriptIdentity;

use super::*;
use crate::{ExternalKind, ExternalLink, LinkEntry, MAX_ALLOWED_SCRIPTS, SourceId};

const SCRIPT_SENTINEL: &str = "net/script-sentinel-71c3.lua";

fn scripts(list: &[&str]) -> Vec<ScriptIdentity> {
    list.iter()
        .map(|script| ScriptIdentity::parse(script).expect("identity"))
        .collect()
}

fn record_of(dir: &Path, id: CredentialRef) -> EntryRecord {
    TypedStore::<EntryRecord>::open(dir, 0)
        .expect("store")
        .load(id)
        .expect("load")
        .into_value()
}

#[test]
fn an_entry_without_a_list_allows_every_script_and_keeps_its_version() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("pw");
    vault.put_entry(&entry).expect("put");

    assert_eq!(vault.allowed_scripts(entry.id).expect("list"), []);
    assert_eq!(record_of(dir.path(), entry.id).stored_version(), 1);
}

#[test]
fn the_list_is_sealed_written_at_5_and_an_empty_list_removes_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("pw");
    vault.put_entry(&entry).expect("put");

    vault
        .set_allowed_scripts(
            entry.id,
            &scripts(&[SCRIPT_SENTINEL, "b.lua", SCRIPT_SENTINEL]),
        )
        .expect("set");

    assert_eq!(
        vault.allowed_scripts(entry.id).expect("list"),
        scripts(&[SCRIPT_SENTINEL, "b.lua"])
    );
    let text = fs::read_to_string(entry_file(dir.path(), entry.id)).expect("read");
    assert!(!text.contains("script-sentinel"), "{text}");
    assert_eq!(record_of(dir.path(), entry.id).stored_version(), 5);
    assert_eq!(
        password_of(&vault.get_entry(entry.id).expect("get").into_value()),
        "pw"
    );

    vault.set_allowed_scripts(entry.id, &[]).expect("clear");
    assert_eq!(vault.allowed_scripts(entry.id).expect("list"), []);
    assert_eq!(record_of(dir.path(), entry.id).stored_version(), 1);
    let many: Vec<String> = (0..=MAX_ALLOWED_SCRIPTS)
        .map(|n| format!("s{n}.lua"))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(matches!(
        vault.set_allowed_scripts(entry.id, &scripts(&many)),
        Err(VaultError::TooManyAllowedScripts)
    ));
}

#[test]
fn the_list_stays_through_a_new_secret_a_new_link_target_details_reopen_and_rotation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("old");
    let link = LinkEntry::new(ExternalLink {
        source: SourceId(Uuid::new_v4()),
        item: Uuid::new_v4(),
        expects: ExternalKind::Password,
    });
    vault.put_entry(&entry).expect("put");
    vault.put_link(&link).expect("put link");
    let listed = scripts(&["a.lua"]);
    for id in [entry.id, link.id] {
        vault.set_allowed_scripts(id, &listed).expect("set");
    }

    let renewed = VaultEntry {
        id: entry.id,
        ..password_entry("new")
    };
    vault.put_entry(&renewed).expect("new secret");
    let moved = LinkEntry {
        id: link.id,
        ..LinkEntry::new(ExternalLink {
            source: SourceId(Uuid::new_v4()),
            item: Uuid::new_v4(),
            expects: ExternalKind::Password,
        })
    };
    vault.put_link(&moved).expect("new target");
    vault
        .set_details(entry.id, Some("label"), None)
        .expect("details");
    for id in [entry.id, link.id] {
        assert_eq!(vault.allowed_scripts(id).expect("list"), listed);
    }

    drop(vault);
    let mut vault = Vault::open(dir.path()).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");
    let before = fs::read_to_string(entry_file(dir.path(), entry.id)).expect("read");
    vault
        .rotate_dek(&[&password_kek("master")])
        .expect("rotate");

    assert_ne!(
        fs::read_to_string(entry_file(dir.path(), entry.id)).expect("read"),
        before
    );
    for id in [entry.id, link.id] {
        assert_eq!(vault.allowed_scripts(id).expect("list"), listed);
    }
    assert_eq!(
        password_of(&vault.get_entry(entry.id).expect("get").into_value()),
        "new"
    );
}

#[test]
fn a_list_that_cannot_be_read_is_an_error_not_an_open_entry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("pw");
    let other = password_entry("pw");
    vault.put_entry(&entry).expect("put");
    vault.put_entry(&other).expect("put");
    vault
        .set_allowed_scripts(entry.id, &scripts(&["a.lua"]))
        .expect("set");
    vault
        .set_allowed_scripts(other.id, &scripts(&["b.lua"]))
        .expect("set");

    // The other entry's list is bound to its own id, so it cannot stand in for this one.
    let mut record = record_of(dir.path(), entry.id);
    *record.scripts_mut() = record_of(dir.path(), other.id).scripts_mut().clone();
    TypedStore::<EntryRecord>::open(dir.path(), 0)
        .expect("store")
        .save(&record)
        .expect("save");

    assert!(vault.allowed_scripts(entry.id).is_err());
    let replaced = VaultEntry {
        id: entry.id,
        ..password_entry("x")
    };
    assert!(vault.put_entry(&replaced).is_err());
}
