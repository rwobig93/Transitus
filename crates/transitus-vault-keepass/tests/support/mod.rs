//! KDBX4 test databases written with the keepass crate's dev-only `save_kdbx4` feature.

#![allow(dead_code)]

use std::cell::Cell;
use std::fs::{self, File};
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use keepass::config::{DatabaseConfig, KdfConfig};
use keepass::db::{EntryId, fields};
use keepass::{Database, DatabaseKey};
use tempfile::TempDir;
use transitus_core::logging::Secret;
use transitus_vault::{SourceId, SourceUnlock};
use transitus_vault_keepass::KeePassSource;
use uuid::Uuid;

pub const PASSWORD: &str = "correct horse battery staple";
pub const KEY_FILE: &[u8] =
    b"a bare key file: KeePass hashes the whole content of a file like this";

/// A temporary folder with a database path and a key file path in it.
pub struct Fixture {
    _dir: TempDir,
    pub database: PathBuf,
    pub key_file: PathBuf,
    /// Every write gets a later modification time, so a rewrite of equal length still
    /// changes the file's stamp on file systems with coarse timestamps.
    writes: Cell<u64>,
}

impl Fixture {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("temp dir");
        Self {
            database: dir.path().join("vault.kdbx"),
            key_file: dir.path().join("vault.keyx"),
            _dir: dir,
            writes: Cell::new(0),
        }
    }

    pub fn write(&self, database: &Database, key: DatabaseKey) {
        let mut out = Vec::new();
        database.save(&mut out, key).expect("save kdbx4");
        fs::write(&self.database, out).expect("write database");
        let n = self.writes.get() + 1;
        self.writes.set(n);
        File::options()
            .write(true)
            .open(&self.database)
            .and_then(|file| {
                file.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000 + n))
            })
            .expect("set modified time");
    }

    pub fn write_key_file(&self) {
        fs::write(&self.key_file, KEY_FILE).expect("write key file");
    }

    /// A source over this fixture's database, with its key file when `key_file` is set.
    pub fn source(&self, key_file: bool) -> KeePassSource {
        KeePassSource::new(
            SourceId(Uuid::from_u128(0x5eed)),
            &self.database,
            key_file.then(|| self.key_file.clone()),
        )
    }
}

/// An empty KDBX4 database whose Argon2d KDF is cheap enough for tests.
pub fn database() -> Database {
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
    } else {
        panic!("the default KDBX4 KDF is no longer Argon2d");
    }
    Database::with_config(config)
}

/// Adds an entry to the root group; `None` leaves the field out entirely.
pub fn add(
    database: &mut Database,
    title: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> Uuid {
    let mut root = database.root_mut();
    let mut entry = root.add_entry();
    entry.set_unprotected(fields::TITLE, title);
    if let Some(username) = username {
        entry.set_unprotected(fields::USERNAME, username);
    }
    if let Some(password) = password {
        entry.set_protected(fields::PASSWORD, password);
    }
    entry.id().uuid()
}

/// Sets the password of an existing entry.
pub fn set_password(database: &mut Database, id: Uuid, password: &str) {
    database
        .entry_mut(EntryId::from_uuid(id))
        .expect("entry")
        .set_protected(fields::PASSWORD, password);
}

pub fn password_key() -> DatabaseKey {
    DatabaseKey::new().with_password(PASSWORD)
}

pub fn password_and_key_file_key() -> DatabaseKey {
    DatabaseKey::new()
        .with_password(PASSWORD)
        .with_keyfile(&mut &KEY_FILE[..])
        .expect("key file")
}

pub fn unlock_with(password: &str) -> SourceUnlock {
    SourceUnlock::Password(Secret::new(password.to_owned()))
}

pub fn unlock() -> SourceUnlock {
    unlock_with(PASSWORD)
}
