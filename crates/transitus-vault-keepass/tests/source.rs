mod support;

use std::fs::{self, File};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

use keepass::DatabaseKey;
use keepass::db::{EntryId, fields};
use transitus_core::model::{BitwardenDataDir, SourceConfig, SourceKind as ConfigKind};
use transitus_vault::{
    CredentialSource, EntryKind, ExternalItem, ExternalKind, SourceError, SourceId, SourceKind,
    SourceState, SourceUnlock,
};
use transitus_vault_keepass::{KeePassSource, MAX_DATABASE_BYTES, MAX_KEY_FILE_BYTES};
use uuid::Uuid;

use support::{
    Fixture, PASSWORD, add, database, password_and_key_file_key, password_key, set_password,
    unlock, unlock_with,
};

fn password_of(source: &KeePassSource, item: Uuid) -> Result<String, SourceError> {
    let secret = source.fetch(item, ExternalKind::Password)?;
    match secret.kind {
        EntryKind::Password(password) => Ok(password.expose_secret().clone()),
        other => panic!("expected a password, got {other:?}"),
    }
}

fn username_of(source: &KeePassSource, item: Uuid) -> Option<String> {
    source
        .fetch(item, ExternalKind::Password)
        .expect("fetch")
        .username
        .map(|name| name.expose_secret().clone())
}

fn unavailable_text(error: SourceError) -> String {
    match error {
        SourceError::Unavailable(text) => text,
        other => panic!("expected Unavailable, got {other:?}"),
    }
}

/// No error or state text names the file it is about.
fn assert_no_path(text: &str, fixture: &Fixture) {
    for path in [&fixture.database, &fixture.key_file] {
        let name = path.file_name().unwrap().to_string_lossy();
        assert!(!text.contains(&*name), "{text:?} names {name}");
        assert!(
            !text.contains(&*path.to_string_lossy()),
            "{text:?} holds a path"
        );
    }
}

#[test]
fn password_only_database_unlocks_and_fetches() {
    let fixture = Fixture::new();
    let mut db = database();
    let server = add(&mut db, "Prod server", Some("root"), Some("s3cret"));
    fixture.write(&db, password_key());

    let source = fixture.source(false);
    assert_eq!(source.kind(), SourceKind::KeePass);
    assert_eq!(source.state(), SourceState::Locked);
    source.unlock(unlock()).expect("unlock");
    assert_eq!(source.state(), SourceState::Unlocked);

    assert_eq!(password_of(&source, server).unwrap(), "s3cret");
    assert_eq!(username_of(&source, server).as_deref(), Some("root"));
}

#[test]
fn password_and_key_file_database_needs_both() {
    let fixture = Fixture::new();
    let mut db = database();
    let item = add(&mut db, "Bastion", Some("ops"), Some("k3y"));
    fixture.write(&db, password_and_key_file_key());
    fixture.write_key_file();

    let with_key = fixture.source(true);
    assert_eq!(
        with_key.unlock(unlock_with("wrong")),
        Err(SourceError::BadUnlock)
    );
    assert_eq!(
        with_key.unlock(SourceUnlock::Nothing),
        Err(SourceError::BadUnlock)
    );
    with_key.unlock(unlock()).expect("password and key file");
    assert_eq!(password_of(&with_key, item).unwrap(), "k3y");

    let without_key = fixture.source(false);
    assert_eq!(without_key.unlock(unlock()), Err(SourceError::BadUnlock));
    assert_eq!(without_key.state(), SourceState::Locked);
}

#[test]
fn key_file_only_database_unlocks_with_nothing() {
    let fixture = Fixture::new();
    let mut db = database();
    let item = add(&mut db, "Router", None, Some("r0uter"));
    let key = DatabaseKey::new()
        .with_keyfile(&mut &support::KEY_FILE[..])
        .unwrap();
    fixture.write(&db, key);
    fixture.write_key_file();

    let source = fixture.source(true);
    source
        .unlock(SourceUnlock::Nothing)
        .expect("key file alone");
    assert_eq!(password_of(&source, item).unwrap(), "r0uter");
}

#[test]
fn no_key_component_is_a_bad_unlock() {
    let fixture = Fixture::new();
    fixture.write(&database(), password_key());
    let source = fixture.source(false);
    assert_eq!(
        source.unlock(SourceUnlock::Nothing),
        Err(SourceError::BadUnlock)
    );
}

#[test]
fn wrong_password_is_a_bad_unlock_without_side_effects() {
    let fixture = Fixture::new();
    let mut db = database();
    let item = add(&mut db, "Prod", Some("root"), Some("pw"));
    fixture.write(&db, password_key());

    let source = fixture.source(false);
    assert_eq!(
        source.unlock(unlock_with("not it")),
        Err(SourceError::BadUnlock)
    );
    assert_eq!(source.state(), SourceState::Locked);
    assert_eq!(
        source.fetch(item, ExternalKind::Password).unwrap_err(),
        SourceError::Locked
    );

    // A failed unlock of an unlocked source keeps it unlocked.
    source.unlock(unlock()).unwrap();
    assert_eq!(
        source.unlock(unlock_with("not it")),
        Err(SourceError::BadUnlock)
    );
    assert_eq!(password_of(&source, item).unwrap(), "pw");
}

#[test]
fn fetch_reports_missing_items_and_missing_passwords() {
    let fixture = Fixture::new();
    let mut db = database();
    let no_password = add(&mut db, "Note only", Some("someone"), None);
    let empty_username = add(&mut db, "Anonymous", Some(""), Some("pw"));
    fixture.write(&db, password_key());

    let source = fixture.source(false);
    source.unlock(unlock()).unwrap();
    assert_eq!(
        source
            .fetch(Uuid::new_v4(), ExternalKind::Password)
            .unwrap_err(),
        SourceError::NotFound
    );
    assert_eq!(
        source
            .fetch(no_password, ExternalKind::Password)
            .unwrap_err(),
        SourceError::WrongKind
    );
    assert_eq!(username_of(&source, empty_username), None);
}

#[test]
fn reloads_after_the_file_changes() {
    let fixture = Fixture::new();
    let mut db = database();
    let item = add(&mut db, "Prod", Some("root"), Some("first"));
    fixture.write(&db, password_key());

    let source = fixture.source(false);
    source.unlock(unlock()).unwrap();
    assert_eq!(password_of(&source, item).unwrap(), "first");

    // Same length, so only the modification time tells the files apart.
    set_password(&mut db, item, "secnd");
    let added = add(&mut db, "Staging", Some("deploy"), Some("new"));
    fixture.write(&db, password_key());
    assert_eq!(password_of(&source, item).unwrap(), "secnd");
    let found = source.browse("staging", 10).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, added);
}

#[test]
fn a_file_rekeyed_elsewhere_locks_the_source() {
    let fixture = Fixture::new();
    let mut db = database();
    let item = add(&mut db, "Prod", Some("root"), Some("pw"));
    fixture.write(&db, password_key());

    let source = fixture.source(false);
    source.unlock(unlock()).unwrap();
    fixture.write(
        &db,
        DatabaseKey::new().with_password("changed in KeePassXC"),
    );

    assert_eq!(
        source.fetch(item, ExternalKind::Password).unwrap_err(),
        SourceError::Locked
    );
    assert_eq!(source.state(), SourceState::Locked);
    source.unlock(unlock_with("changed in KeePassXC")).unwrap();
    assert_eq!(password_of(&source, item).unwrap(), "pw");
}

#[test]
fn an_unreadable_file_keeps_the_held_database_until_it_is_back() {
    let fixture = Fixture::new();
    let mut db = database();
    let item = add(&mut db, "Prod", Some("root"), Some("pw"));
    fixture.write(&db, password_key());

    let source = fixture.source(false);
    source.unlock(unlock()).unwrap();
    fs::write(&fixture.database, b"half-written").unwrap();
    let text = unavailable_text(source.fetch(item, ExternalKind::Password).unwrap_err());
    assert_no_path(&text, &fixture);
    assert_eq!(source.state(), SourceState::Unlocked);

    fixture.write(&db, password_key());
    assert_eq!(password_of(&source, item).unwrap(), "pw");
}

#[test]
fn files_over_their_caps_are_refused_unread() {
    let fixture = Fixture::new();
    File::create(&fixture.database)
        .unwrap()
        .set_len(MAX_DATABASE_BYTES + 1)
        .unwrap();
    let source = fixture.source(false);
    let text = unavailable_text(source.unlock(unlock()).unwrap_err());
    assert!(text.contains("64 MiB"), "{text}");
    assert_no_path(&text, &fixture);
    assert!(matches!(source.state(), SourceState::Unavailable(_)));

    let fixture = Fixture::new();
    fixture.write(&database(), password_and_key_file_key());
    File::create(&fixture.key_file)
        .unwrap()
        .set_len(MAX_KEY_FILE_BYTES + 1)
        .unwrap();
    let source = fixture.source(true);
    let text = unavailable_text(source.unlock(unlock()).unwrap_err());
    assert!(text.contains("1 MiB"), "{text}");
    assert_no_path(&text, &fixture);
    assert!(matches!(source.state(), SourceState::Unavailable(_)));
}

#[test]
fn files_at_their_caps_are_read() {
    let fixture = Fixture::new();
    let key_file = vec![0x5a; usize::try_from(MAX_KEY_FILE_BYTES).unwrap()];
    fs::write(&fixture.key_file, &key_file).unwrap();
    let key = DatabaseKey::new()
        .with_password(PASSWORD)
        .with_keyfile(&mut key_file.as_slice())
        .unwrap();
    fixture.write(&database(), key);
    fixture
        .source(true)
        .unlock(unlock())
        .expect("key file at the cap");
}

#[test]
fn missing_and_irregular_files_are_unavailable() {
    let fixture = Fixture::new();
    let source = fixture.source(false);
    let text = unavailable_text(source.unlock(unlock()).unwrap_err());
    assert!(text.contains("does not exist"), "{text}");
    assert_no_path(&text, &fixture);
    assert!(matches!(source.state(), SourceState::Unavailable(_)));

    fs::create_dir(&fixture.database).unwrap();
    let text = unavailable_text(source.unlock(unlock()).unwrap_err());
    assert!(text.contains("not a regular file"), "{text}");

    let fixture = Fixture::new();
    fixture.write(&database(), password_and_key_file_key());
    let source = fixture.source(true);
    let text = unavailable_text(source.unlock(unlock()).unwrap_err());
    assert!(text.contains("key file does not exist"), "{text}");
    assert_no_path(&text, &fixture);
    assert!(matches!(source.state(), SourceState::Unavailable(_)));
}

#[test]
fn a_file_that_is_not_a_database_is_unavailable() {
    let fixture = Fixture::new();
    fs::write(&fixture.database, b"<html>not a kdbx</html>").unwrap();
    let text = unavailable_text(fixture.source(false).unlock(unlock()).unwrap_err());
    assert_no_path(&text, &fixture);
    assert!(!text.contains("html"), "{text}");
}

#[test]
fn lock_drops_the_database_and_is_idempotent() {
    let fixture = Fixture::new();
    let mut db = database();
    let item = add(&mut db, "Prod", Some("root"), Some("pw"));
    fixture.write(&db, password_key());

    let source = fixture.source(false);
    source.lock();
    source.unlock(unlock()).unwrap();
    source.lock();
    source.lock();
    assert_eq!(source.state(), SourceState::Locked);
    assert_eq!(
        source.fetch(item, ExternalKind::Password).unwrap_err(),
        SourceError::Locked
    );
    assert_eq!(source.browse("", 10).unwrap_err(), SourceError::Locked);

    // Nothing of the previous unlock survives: the new file only opens with its own key.
    fixture.write(&db, DatabaseKey::new().with_password("other"));
    assert_eq!(source.unlock(unlock()), Err(SourceError::BadUnlock));
}

#[test]
fn an_unlock_racing_a_lock_is_discarded() {
    let fixture = Fixture::new();
    let mut db = database();
    add(&mut db, "Prod", Some("root"), Some("pw"));
    fixture.write(&db, password_key());

    let source = Arc::new(fixture.source(false));
    let unlocking = {
        let source = Arc::clone(&source);
        thread::spawn(move || source.unlock(unlock()))
    };
    // Locks keep coming for the whole unlock (a file read plus a KDF run), so one always
    // lands between its start and its commit.
    while !unlocking.is_finished() {
        source.lock();
    }
    assert_eq!(unlocking.join().unwrap(), Err(SourceError::Locked));
    assert_eq!(source.state(), SourceState::Locked);
}

#[test]
fn browse_matches_title_and_username_case_insensitively() {
    let fixture = Fixture::new();
    let mut db = database();
    let prod = add(&mut db, "Prod DB", Some("postgres"), Some("a"));
    let web = add(&mut db, "web-01", Some("Deploy"), Some("b"));
    let bare = add(&mut db, "Printer", None, Some("c"));
    let untitled = {
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set_protected(fields::PASSWORD, "d");
        entry.id().uuid()
    };
    fixture.write(&db, password_key());

    let source = fixture.source(false);
    source.unlock(unlock()).unwrap();

    let ids = |query: &str, limit: usize| -> Vec<Uuid> {
        source
            .browse(query, limit)
            .unwrap()
            .into_iter()
            .map(|item| item.id)
            .collect()
    };
    assert_eq!(ids("PROD", 10), vec![prod]);
    assert_eq!(ids("deploy", 10), vec![web]);
    assert_eq!(ids("  pr  ", 10), vec![bare, prod]);
    assert_eq!(ids("nothing", 10), Vec::<Uuid>::new());
    assert_eq!(ids("", 10), vec![untitled, bare, prod, web]);
    assert_eq!(ids("", 2), vec![untitled, bare]);
    assert_eq!(ids("", 0), Vec::<Uuid>::new());

    let items = source.browse("web", 10).unwrap();
    assert_eq!(
        items,
        vec![ExternalItem {
            id: web,
            title: "web-01".to_owned(),
            username: Some("Deploy".to_owned()),
            host: None,
            fields: Vec::new(),
        }]
    );
    let bare_item = &source.browse("printer", 1).unwrap()[0];
    assert_eq!(bare_item.username, None);
}

#[test]
fn recycle_bin_entries_are_still_returned() {
    let fixture = Fixture::new();
    let mut db = database();
    let bin = {
        let mut root = db.root_mut();
        let mut group = root.add_group();
        group.name = "Recycle Bin".to_owned();
        let mut entry = group.add_entry();
        entry.set_unprotected(fields::TITLE, "Old server");
        entry.set_protected(fields::PASSWORD, "binned");
        let entry = entry.id().uuid();
        (group.id().uuid(), entry)
    };
    db.meta.recyclebin_uuid = Some(bin.0);
    fixture.write(&db, password_key());

    let source = fixture.source(false);
    source.unlock(unlock()).unwrap();
    assert_eq!(password_of(&source, bin.1).unwrap(), "binned");
    assert_eq!(source.browse("old", 10).unwrap().len(), 1);
}

#[test]
fn debug_output_names_neither_path_nor_secret() {
    let fixture = Fixture::new();
    let mut db = database();
    let item = add(&mut db, "Prod", Some("root"), Some("pw-in-debug"));
    fixture.write(&db, password_key());
    let source = fixture.source(false);
    source.unlock(unlock()).unwrap();

    let debug = format!("{source:?}");
    assert_no_path(&debug, &fixture);
    assert!(!debug.contains(PASSWORD));
    let secret = format!("{:?}", source.fetch(item, ExternalKind::Password).unwrap());
    assert!(!secret.contains("pw-in-debug"), "{secret}");
    assert!(!secret.contains("root"), "{secret}");
}

#[test]
fn from_config_takes_keepass_sources_only() {
    let id = Uuid::from_u128(7);
    let database = PathBuf::from(if cfg!(windows) {
        r"C:\k\vault.kdbx"
    } else {
        "/k/vault.kdbx"
    });
    let key_file = database.with_extension("keyx");
    let config = SourceConfig {
        id,
        name: "Team".to_owned(),
        kind: ConfigKind::KeePass {
            database: database.clone(),
            key_file: Some(key_file.clone()),
        },
        unlock: transitus_core::model::SourceUnlock::Ask,
    };
    let source = KeePassSource::from_config(&config).expect("keepass");
    assert_eq!(source.id(), SourceId(id));
    assert_eq!(source.database_path(), database);
    assert_eq!(source.key_file_path(), Some(key_file.as_path()));

    let bitwarden = SourceConfig {
        kind: ConfigKind::BitwardenCli {
            executable: None,
            data_dir: BitwardenDataDir::Isolated,
        },
        ..config
    };
    assert!(KeePassSource::from_config(&bitwarden).is_none());
}

#[test]
fn entry_ids_round_trip_through_the_file() {
    let fixture = Fixture::new();
    let mut db = database();
    let pinned = Uuid::from_u128(0x1234_5678_9abc_def0_1234_5678_9abc_def0);
    db.root_mut()
        .add_entry_with_id(EntryId::from_uuid(pinned))
        .unwrap()
        .set_protected(fields::PASSWORD, "pinned");
    fixture.write(&db, password_key());

    let source = fixture.source(false);
    source.unlock(unlock()).unwrap();
    assert_eq!(password_of(&source, pinned).unwrap(), "pinned");
}

#[test]
fn the_url_and_plain_custom_strings_are_read_and_protected_ones_are_not() {
    let fixture = Fixture::new();
    let mut db = database();
    let item = add(&mut db, "Prod", Some("root"), Some("s3cret"));
    {
        let mut entry = db.entry_mut(EntryId::from_uuid(item)).expect("entry");
        entry.set_unprotected(fields::URL, "  https://prod.example  ");
        entry.set_unprotected(fields::NOTES, "NOTES-SENTINEL");
        entry.set_unprotected("Environment", "production");
        entry.set_protected("API key", "PROTECTED-SENTINEL");
        entry.set_unprotected("otp", "otpauth://OTP-SENTINEL");
    }
    let bare = add(&mut db, "Bare", None, Some("x"));
    fixture.write(&db, password_key());

    let source = fixture.source(false);
    source.unlock(unlock()).expect("unlock");
    let secret = source.fetch(item, ExternalKind::Password).expect("fetch");
    assert_eq!(secret.host.as_deref(), Some("https://prod.example"));
    let pairs: Vec<_> = secret
        .fields
        .iter()
        .map(|f| (f.name.as_str(), f.value.as_str()))
        .collect();
    assert_eq!(pairs, [("Environment", "production")]);

    let listed = source.browse("prod", 10).expect("browse");
    assert_eq!(listed[0].host.as_deref(), Some("https://prod.example"));
    assert_eq!(listed[0].fields, secret.fields);

    let none = source.fetch(bare, ExternalKind::Password).expect("fetch");
    assert_eq!(none.host, None);
    assert!(none.fields.is_empty());
}
