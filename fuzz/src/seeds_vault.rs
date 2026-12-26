//! Seed corpus generator and corpus replay test for `storage_load`, `keepass_open` and
//! `bitwarden_items` (test builds only).
//!
//! `cargo test --manifest-path fuzz/Cargo.toml --lib -- --ignored write_vault_seeds` regenerates
//! `fuzz/corpus/{storage_load,keepass_open,bitwarden_items}/`. The always-on
//! `vault_corpora_replay_cleanly` test runs them, and every saved reproducer under
//! `fuzz/regressions/<target>/`, through the harnesses.

use std::fs;
use std::path::{Path, PathBuf};

use keepass::config::{DatabaseConfig, KdfConfig};
use keepass::db::fields;
use keepass::{Database, DatabaseKey};
use transitus_vault_keepass::fuzzing::PASSWORD;

use crate::{bitwarden_items, keepass_open, storage_load};

fn corpus_dir(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target)
}

fn write_seed(target: &str, name: &str, input: &[u8]) {
    let dir = corpus_dir(target);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(name), input).unwrap();
}

fn moded(mode: u8, payload: &str) -> Vec<u8> {
    let mut input = vec![mode];
    input.extend_from_slice(payload.as_bytes());
    input
}

fn write_storage_seeds() {
    let target = "storage_load";
    let id = "00000000-0000-4000-8000-000000000001";
    for (name, mode, text) in [
        (
            "folder_current",
            1,
            format!("schema_version = 1\nid = \"{id}\"\nname = \"x\"\n"),
        ),
        (
            "folder_negative_version",
            1,
            "schema_version = -1\nname = \"x\"\n".to_owned(),
        ),
        (
            "folder_wide_version",
            1,
            "schema_version = 4294967297\nname = \"x\"\n".to_owned(),
        ),
        (
            "folder_future_version",
            1,
            "schema_version = 4294967295\nname = \"x\"\n".to_owned(),
        ),
        (
            "session_v1",
            0,
            format!("schema_version = 1\nid = \"{id}\"\nname = \"host\"\n"),
        ),
        (
            "highlight_v1",
            2,
            format!("schema_version = 1\nid = \"{id}\"\nname = \"h\"\n"),
        ),
        (
            "ssh_profile_v1",
            3,
            format!("schema_version = 1\nid = \"{id}\"\nname = \"p\"\n"),
        ),
        ("settings_empty", 4, "schema_version = 1\n".to_owned()),
        ("no_version", 4, "name = \"x\"\n".to_owned()),
        (
            "version_not_integer",
            4,
            "schema_version = \"1\"\n".to_owned(),
        ),
    ] {
        write_seed(target, name, &moded(mode, &text));
    }
}

fn write_keepass_seeds() {
    let target = "keepass_open";
    let mut config = DatabaseConfig::default();
    if let KdfConfig::Argon2 {
        iterations,
        memory,
        parallelism,
        ..
    } = &mut config.kdf_config
    {
        *iterations = 1;
        *memory = 64 * 1024;
        *parallelism = 1;
    }
    let key = || DatabaseKey::new().with_password(PASSWORD);

    let mut database = Database::with_config(config);
    let mut out = Vec::new();
    database.save(&mut out, key()).unwrap();
    write_seed(target, "empty_kdbx4", &out);

    let mut root = database.root_mut();
    let mut entry = root.add_entry();
    entry.set_unprotected(fields::TITLE, "title");
    entry.set_unprotected(fields::USERNAME, "user");
    entry.set_protected(fields::PASSWORD, "secret");
    let mut group = root.add_group();
    group.name = "nested".to_owned();
    let mut inner = group.add_entry();
    inner.set_unprotected(fields::TITLE, "inner");
    let mut out = Vec::new();
    database.save(&mut out, key()).unwrap();
    write_seed(target, "entries_kdbx4", &out);

    // A second rounds field over the bounds after one within them.
    let mut header = vec![0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 1, 0, 3, 0];
    for rounds in [1u64, 1 << 40] {
        header.extend([6, 8, 0]);
        header.extend(rounds.to_le_bytes());
    }
    header.extend([0, 0, 0]);
    write_seed(target, "two_rounds_kdbx3", &header);
}

fn write_bitwarden_seeds() {
    let target = "bitwarden_items";
    let id = "11111111-2222-4333-8444-555555555555";
    let login = format!(
        r#"{{"id":"{id}","type":1,"name":"site","login":{{"username":"u","password":"p","uris":[{{"uri":"https://example.com"}}]}},"fields":[{{"type":0,"name":"a","value":"b"}},{{"type":1,"name":"h","value":"x"}}]}}"#
    );
    write_seed(target, "get_item", &moded(0, &login));
    write_seed(
        target,
        "list_items",
        &moded(1, &format!(r#"[{login},{{"id":"x","type":2}}]"#)),
    );
    write_seed(target, "status", &moded(2, r#"{"status":"unlocked"}"#));
    write_seed(target, "session_key", &moded(3, "abc123=="));
    write_seed(target, "search", &moded(4, "example"));
}

#[test]
#[ignore = "regenerates the committed seed corpora"]
fn write_vault_seeds() {
    write_storage_seeds();
    write_keepass_seeds();
    write_bitwarden_seeds();
}

fn replay(dir: &Path, run: fn(&[u8])) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut files = 0;
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_file() {
            run(&fs::read(&path).unwrap());
            files += 1;
        }
    }
    files
}

#[test]
fn vault_corpora_replay_cleanly() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for (target, run) in [
        ("storage_load", storage_load::run as fn(&[u8])),
        ("keepass_open", keepass_open::run as fn(&[u8])),
        ("bitwarden_items", bitwarden_items::run as fn(&[u8])),
    ] {
        let seeds = replay(&root.join("corpus").join(target), run);
        assert!(seeds > 0, "no seeds found for {target}");
        replay(&root.join("regressions").join(target), run);
    }
}
