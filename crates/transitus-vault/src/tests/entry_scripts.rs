//! The scripts allowed to read an entry: a sealed list kept with the entry through every write.

use transitus_core::model::ScriptIdentity;

use super::*;
use crate::{ExternalKind, ExternalLink, LinkEntry, MAX_ALLOWED_SCRIPTS, SourceId, StoredScripts};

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

fn put_restricted_link(vault: &mut Vault) -> CredentialRef {
    let link = LinkEntry::new(ExternalLink {
        source: SourceId(Uuid::new_v4()),
        item: Uuid::new_v4(),
        expects: ExternalKind::Password,
    });
    vault.put_link(&link).expect("put link");
    vault
        .set_allowed_scripts(link.id, &scripts(&["a.lua"]))
        .expect("set");
    link.id
}

/// A vault with a restricted local entry and a restricted link.
fn restricted(dir: &Path) -> (Vault, [CredentialRef; 2]) {
    let mut vault = Vault::create(dir, &password_kek("master")).expect("create");
    let entry = password_entry("pw");
    vault.put_entry(&entry).expect("put");
    vault
        .set_allowed_scripts(entry.id, &scripts(&["a.lua"]))
        .expect("set");
    let link = put_restricted_link(&mut vault);
    (vault, [entry.id, link])
}

/// Removes the list from the entry file, as someone who can write the folder but has no key:
/// with the version lowered to the one an entry without a list has.
fn remove_list(dir: &Path, id: CredentialRef) {
    let path = entry_file(dir, id);
    let text = fs::read_to_string(&path).expect("read");
    let (kept, _) = text.split_once("[scripts]").expect("the last table");
    let version = if kept.contains("[external]") { 3 } else { 1 };
    let lowered = kept.replace("schema_version = 5", &format!("schema_version = {version}"));
    assert_ne!(lowered, kept);
    fs::write(path, lowered).expect("write");
}

#[test]
fn a_removed_list_is_an_error_not_an_open_entry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, ids) = restricted(dir.path());

    for id in ids {
        remove_list(dir.path(), id);

        assert!(matches!(
            vault.allowed_scripts(id),
            Err(VaultError::AllowedScriptsMissing(missing)) if missing == id
        ));
        assert_eq!(
            vault.stored_scripts(id).expect("read"),
            StoredScripts::Missing
        );
    }
    assert!(
        vault.get_entry(ids[0]).is_ok(),
        "the user's own sessions still read it"
    );
}

#[test]
fn a_removed_list_with_a_rewritten_purpose_cannot_be_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, ids) = restricted(dir.path());

    for id in ids {
        remove_list(dir.path(), id);
        let store = TypedStore::<EntryRecord>::open(dir.path(), 0).expect("store");
        let mut record = store.load(id).expect("load").into_value();
        let purpose = &mut record.sealed_mut().raw_header_mut()[7];
        assert_eq!(*purpose, 14);
        *purpose = 1;
        store.save(&record).expect("save");

        assert_eq!(vault.allowed_scripts(id).expect("looks open"), []);
        assert!(matches!(vault.open_entry(id), Err(VaultError::Decrypt)));
    }
}

#[test]
fn a_removed_list_stops_a_rotation_and_a_new_secret() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, [entry, link]) = restricted(dir.path());
    remove_list(dir.path(), entry);
    let renewed = VaultEntry {
        id: entry,
        ..password_entry("new")
    };

    assert!(matches!(
        vault.put_entry(&renewed),
        Err(VaultError::AllowedScriptsMissing(_))
    ));
    assert!(matches!(
        vault.rotate_dek(&[&password_kek("master")]),
        Err(VaultError::AllowedScriptsMissing(id)) if id == entry
    ));
    assert!(vault.rotation_pending().expect("header"));
    assert!(matches!(
        vault.allowed_scripts(entry),
        Err(VaultError::AllowedScriptsMissing(_))
    ));

    // The user puts the list back, although the rotation is unfinished, and finishes it.
    let listed = scripts(&["a.lua"]);
    vault
        .repair_allowed_scripts(entry, &listed)
        .expect("repair");
    vault
        .rotate_dek(&[&password_kek("master")])
        .expect("finish");
    for id in [entry, link] {
        assert_eq!(vault.allowed_scripts(id).expect("list"), listed);
    }
    vault.put_entry(&renewed).expect("new secret");
    assert_eq!(vault.allowed_scripts(entry).expect("list"), listed);
}

/// A vault of a build that sealed the secret of an entry with a list like any other
/// (schema 5): a local entry and a link, each allowing `net/listed.lua`.
const EARLIER_VAULT: &str = include_str!("fixtures/unbound_scripts/vault.toml");
const EARLIER_ENTRY: &str = include_str!("fixtures/unbound_scripts/entry.toml");
const EARLIER_LINK: &str = include_str!("fixtures/unbound_scripts/link.toml");

fn earlier_vault(dir: &Path) -> (Vault, [CredentialRef; 2]) {
    fs::create_dir_all(dir.join("entries")).expect("mkdir");
    fs::write(dir.join(crate::VAULT_FILE), EARLIER_VAULT).expect("write");
    let ids = [EARLIER_ENTRY, EARLIER_LINK].map(|text| {
        let id = text
            .lines()
            .find_map(|line| line.strip_prefix("id = \"")?.strip_suffix('"'))
            .expect("id");
        let id = CredentialRef(Uuid::parse_str(id).expect("uuid"));
        fs::write(entry_file(dir, id), text).expect("write");
        id
    });
    let mut vault = Vault::open(dir).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");
    (vault, ids)
}

#[test]
fn a_list_from_an_earlier_build_reads_and_is_bound_by_the_next_save_and_by_a_rotation() {
    let listed = scripts(&["net/listed.lua"]);
    let bound = |dir: &Path, id| record_of(dir, id).is_bound().expect("header");
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, [entry, link]) = earlier_vault(dir.path());
    for id in [entry, link] {
        assert_eq!(vault.allowed_scripts(id).expect("list"), listed);
        assert!(!bound(dir.path(), id));
    }
    let stored = vault.get_entry(entry).expect("get").into_value();
    assert_eq!(password_of(&stored), "fixture-secret");

    vault.put_entry(&stored).expect("save");
    assert!(bound(dir.path(), entry));
    assert_eq!(vault.allowed_scripts(entry).expect("list"), listed);
    fs::write(entry_file(dir.path(), entry), "damaged").expect("write");
    assert!(
        record_of(dir.path(), entry).is_bound().expect("header"),
        "no backup from before is left"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, ids) = earlier_vault(dir.path());
    vault
        .rotate_dek(&[&password_kek("master")])
        .expect("rotate");
    for id in ids {
        assert!(bound(dir.path(), id));
        assert_eq!(vault.allowed_scripts(id).expect("list"), listed);
        assert_eq!(record_of(dir.path(), id).stored_version(), 5);
    }
    assert_eq!(
        password_of(&vault.get_entry(entry).expect("get").into_value()),
        "fixture-secret"
    );
}

#[test]
fn a_change_of_the_details_alone_binds_a_list_from_an_earlier_build() {
    type Change = fn(&mut Vault, CredentialRef) -> crate::Result<()>;
    let changes: [Change; 4] = [
        |vault, id| vault.set_label(id, Some("name")),
        |vault, id| vault.set_details(id, Some("name"), Some("user")),
        |vault, id| vault.set_details_and_tags(id, None, None, &["prod".to_owned()]),
        |vault, id| vault.set_host_and_fields(id, Some("web.example"), &[]),
    ];
    let listed = scripts(&["net/listed.lua"]);
    for change in changes {
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut vault, ids) = earlier_vault(dir.path());
        for id in ids {
            change(&mut vault, id).expect("change");

            let record = record_of(dir.path(), id);
            assert!(record.is_bound().expect("header"));
            assert_eq!(record.stored_version(), 5);
            assert_eq!(vault.allowed_scripts(id).expect("list"), listed);
            fs::write(entry_file(dir.path(), id), "damaged").expect("write");
            assert!(
                record_of(dir.path(), id).is_bound().expect("header"),
                "no backup from before is left"
            );
            vault.repair_allowed_scripts(id, &listed).expect("repair");

            remove_list(dir.path(), id);
            assert!(matches!(
                vault.allowed_scripts(id),
                Err(VaultError::AllowedScriptsMissing(_))
            ));
        }
        assert_eq!(
            password_of(&vault.get_entry(ids[0]).expect("get").into_value()),
            "fixture-secret"
        );
    }
}

#[test]
fn a_change_of_the_details_fails_when_an_unbound_list_cannot_be_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, [entry, link]) = earlier_vault(dir.path());
    let store = TypedStore::<EntryRecord>::open(dir.path(), 0).expect("store");
    let mut record = record_of(dir.path(), entry);
    *record.scripts_mut() = record_of(dir.path(), link).scripts_mut().clone();
    store.save(&record).expect("save");
    let before = fs::read(entry_file(dir.path(), entry)).expect("read");

    assert!(vault.set_label(entry, Some("name")).is_err());
    assert_eq!(
        fs::read(entry_file(dir.path(), entry)).expect("read"),
        before
    );
}

#[test]
fn setting_a_list_leaves_no_unrestricted_backup() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = Vault::create(dir.path(), &password_kek("master")).expect("create");
    let entry = password_entry("pw");
    vault.put_entry(&entry).expect("put");
    vault.put_entry(&entry).expect("put again");
    let backups = || files_under(&dir.path().join("entries").join(".backups"));
    assert_eq!(backups().len(), 1);

    for list in [&["a.lua", "b.lua"][..], &["a.lua"]] {
        vault
            .set_allowed_scripts(entry.id, &scripts(list))
            .expect("set");
        let [backup] = &backups()[..] else {
            panic!("one backup: {:?}", backups());
        };
        assert_eq!(
            fs::read(backup).expect("read"),
            fs::read(entry_file(dir.path(), entry.id)).expect("read"),
            "the backup is the version with the list"
        );
    }
    vault.set_label(entry.id, Some("name")).expect("label");
    assert_eq!(backups().len(), 2, "other changes keep backups as before");
}

#[test]
fn a_list_read_from_a_backup_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, [entry, _]) = restricted(dir.path());
    fs::write(entry_file(dir.path(), entry), "damaged").expect("write");
    let listed = scripts(&["a.lua"]);

    assert!(matches!(
        vault.allowed_scripts(entry),
        Err(VaultError::EntryNeedsRepair(_))
    ));
    assert_eq!(
        vault.stored_scripts(entry).expect("read"),
        StoredScripts::FromBackup(listed.clone())
    );
    assert!(matches!(
        vault.set_allowed_scripts(entry, &listed),
        Err(VaultError::EntryNeedsRepair(_))
    ));

    vault
        .repair_allowed_scripts(entry, &listed)
        .expect("repair");
    assert_eq!(vault.allowed_scripts(entry).expect("list"), listed);
    assert_eq!(
        password_of(&vault.get_entry(entry).expect("get").into_value()),
        "pw"
    );
}

#[test]
fn removing_the_list_makes_the_entry_open_again_at_its_lowest_schema() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, ids) = restricted(dir.path());

    for (id, version) in ids.into_iter().zip([1, 3]) {
        vault.set_allowed_scripts(id, &[]).expect("clear");

        assert_eq!(vault.allowed_scripts(id).expect("list"), []);
        let mut record = record_of(dir.path(), id);
        assert_eq!(record.stored_version(), version);
        assert_eq!(
            record.sealed_mut().raw_header_mut()[7],
            1,
            "earlier builds read the secret again"
        );
    }
    assert!(vault.get_entry(ids[0]).is_ok());
}
