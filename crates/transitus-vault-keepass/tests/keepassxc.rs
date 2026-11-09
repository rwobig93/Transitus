//! A database written by KeePassXC itself: `keepassxc-cli` 2.7.10 (Alpine 3.22 package),
//! KDBX 4.1, AES-256 cipher, AES-KDF, password plus a generated XML v2 key file (`.keyx`).
//! Made with `db-create -t 100 -p --set-key-file`, `mkdir Servers`, `add` for
//! "Servers/Prod DB" (root / prod-Pa55), "Bastion" (ops / bastion-Pa55) and "Old router"
//! (admin / old-Pa55), then `rm "Old router"`, which moved it into the recycle bin.

use std::path::PathBuf;

use transitus_core::logging::Secret;
use transitus_vault::{
    CredentialSource, EntryKind, ExternalKind, SourceError, SourceId, SourceUnlock,
};
use transitus_vault_keepass::KeePassSource;
use uuid::Uuid;

const PASSWORD: &str = "keepassxc fixture";

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn source(key_file: bool) -> KeePassSource {
    KeePassSource::new(
        SourceId(Uuid::from_u128(0xcafe)),
        fixture("keepassxc.kdbx"),
        key_file.then(|| fixture("keepassxc.keyx")),
    )
}

fn unlock(password: &str) -> SourceUnlock {
    SourceUnlock::Password(Secret::new(password.to_owned()))
}

fn password(source: &KeePassSource, title: &str) -> (String, Option<String>) {
    let item = source.browse(title, 1).unwrap().remove(0);
    assert_eq!(item.title, title);
    let secret = source.fetch(item.id, ExternalKind::Password).unwrap();
    let EntryKind::Password(password) = secret.kind else {
        panic!("not a password");
    };
    (
        password.expose_secret().clone(),
        secret.username.map(|name| name.expose_secret().clone()),
    )
}

#[test]
fn keepassxc_database_opens_with_password_and_key_file() {
    let source = source(true);
    source.unlock(unlock(PASSWORD)).expect("unlock");

    let titles: Vec<String> = source
        .browse("", 10)
        .unwrap()
        .into_iter()
        .map(|item| item.title)
        .collect();
    assert_eq!(titles, ["Bastion", "Old router", "Prod DB"]);

    assert_eq!(
        password(&source, "Prod DB"),
        ("prod-Pa55".into(), Some("root".into()))
    );
    assert_eq!(
        password(&source, "Bastion"),
        ("bastion-Pa55".into(), Some("ops".into()))
    );
    // Moved to the recycle bin by KeePassXC, still returned.
    assert_eq!(
        password(&source, "Old router"),
        ("old-Pa55".into(), Some("admin".into()))
    );
}

#[test]
fn keepassxc_database_refuses_a_partial_key() {
    assert_eq!(
        source(true).unlock(unlock("wrong")),
        Err(SourceError::BadUnlock)
    );
    assert_eq!(
        source(false).unlock(unlock(PASSWORD)),
        Err(SourceError::BadUnlock)
    );
    assert_eq!(
        source(true).unlock(SourceUnlock::Nothing),
        Err(SourceError::BadUnlock)
    );
}
