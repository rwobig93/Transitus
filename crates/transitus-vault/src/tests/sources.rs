//! External credential sources: lock coupling with the vault and secret-free errors.

use std::sync::{Arc, Mutex};

use super::*;
use crate::test_support::FakeSource;
use crate::{
    CredentialSource, ExternalKind, SourceError, SourceId, SourceKind, SourceState, SourceUnlock,
};

const SOURCE_PASSWORD: &str = "SOURCE-PASSWORD-SENTINEL-41d2";
const ITEM_TITLE: &str = "ITEM-TITLE-SENTINEL-9b0e";
const ITEM_USER: &str = "ITEM-USER-SENTINEL-c6a3";
const ITEM_SECRET: &str = "ITEM-SECRET-SENTINEL-2f77";
const WRONG_PASSWORD: &str = "WRONG-PASSWORD-SENTINEL-77e1";

fn password(text: &str) -> SourceUnlock {
    SourceUnlock::Password(Secret::new(text.to_owned()))
}

fn unlocked_vault(dir: &Path) -> Vault {
    Vault::create(dir, &password_kek("master")).expect("create")
}

/// An unlocked vault with two unlocked sources attached.
fn vault_with_open_sources(dir: &Path) -> (Vault, [Arc<FakeSource>; 2]) {
    let mut vault = unlocked_vault(dir);
    let sources = [FakeSource::new(SOURCE_PASSWORD), FakeSource::new("other")];
    for (source, secret) in sources.iter().zip([SOURCE_PASSWORD, "other"]) {
        vault.attach_source(Arc::clone(source) as Arc<dyn CredentialSource>);
        vault
            .sources()
            .unlock(source.id(), password(secret))
            .expect("unlock source");
        assert!(source.is_unlocked());
    }
    (vault, sources)
}

fn assert_all_locked(sources: &[Arc<FakeSource>]) {
    for source in sources {
        assert!(
            !source.is_unlocked(),
            "source {} stayed unlocked",
            source.id()
        );
        assert_eq!(source.state(), SourceState::Locked);
    }
}

#[test]
fn vault_lock_locks_every_source() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, sources) = vault_with_open_sources(dir.path());

    vault.lock();

    assert_all_locked(&sources);
}

#[test]
fn idle_lock_locks_every_source() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, sources) = vault_with_open_sources(dir.path());
    let threshold = Duration::from_secs(60);
    let start = Instant::now();
    vault.touch_at(start);

    assert!(!vault.check_idle_at(start, threshold));
    assert!(sources.iter().all(|source| source.is_unlocked()));
    assert!(vault.check_idle_at(start + threshold, threshold));

    assert_all_locked(&sources);
}

#[test]
fn dropping_the_vault_locks_every_source() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, sources) = vault_with_open_sources(dir.path());
    let handle = vault.sources().get(sources[0].id()).expect("attached");

    drop(vault);

    assert_all_locked(&sources);
    assert!(matches!(
        handle.unlock(password(SOURCE_PASSWORD)),
        Err(VaultError::Locked)
    ));
    assert!(!sources[0].is_unlocked());
}

#[test]
fn a_source_cannot_unlock_while_the_vault_is_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(unlocked_vault(dir.path()));
    let mut vault = Vault::open(dir.path()).expect("open");
    let source = FakeSource::new(SOURCE_PASSWORD);
    vault.attach_source(Arc::clone(&source) as Arc<dyn CredentialSource>);

    assert!(matches!(
        vault
            .sources()
            .unlock(source.id(), password(SOURCE_PASSWORD)),
        Err(VaultError::Locked)
    ));
    assert_eq!(source.unlocks(), 0, "the backend was never asked");

    vault.unlock(&password_kek("master")).expect("unlock vault");
    let handle = vault.sources().get(source.id()).expect("attached");
    handle.unlock(password(SOURCE_PASSWORD)).expect("unlock");
    vault.lock();
    assert!(!source.is_unlocked());

    assert!(
        matches!(
            handle.unlock(password(SOURCE_PASSWORD)),
            Err(VaultError::Locked)
        ),
        "a handle taken while unlocked follows the vault"
    );
    assert!(!source.is_unlocked());
}

#[test]
fn a_vault_lock_during_a_source_unlock_leaves_the_source_locked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let vault = Arc::new(Mutex::new(unlocked_vault(dir.path())));
    let source = FakeSource::new(SOURCE_PASSWORD);
    let handle = {
        let mut guard = vault.lock().expect("lock");
        guard.attach_source(Arc::clone(&source) as Arc<dyn CredentialSource>);
        guard.sources().get(source.id()).expect("attached")
    };
    let locker = Arc::clone(&vault);
    source.during_unlock(move || {
        let mut guard = locker.lock().expect("lock");
        guard.lock();
        guard.unlock(&password_kek("master")).expect("unlock again");
    });

    assert!(matches!(
        handle.unlock(password(SOURCE_PASSWORD)),
        Err(VaultError::Locked)
    ));

    assert!(vault.lock().expect("lock").is_unlocked());
    assert!(
        !source.is_unlocked(),
        "an unlock that spanned a vault lock must not count"
    );
}

#[test]
fn attaching_to_a_locked_vault_locks_the_source() {
    let dir = tempfile::tempdir().expect("tempdir");
    drop(unlocked_vault(dir.path()));
    let mut vault = Vault::open(dir.path()).expect("open");
    let source = FakeSource::new(SOURCE_PASSWORD);
    source
        .unlock(password(SOURCE_PASSWORD))
        .expect("direct unlock");

    vault.attach_source(Arc::clone(&source) as Arc<dyn CredentialSource>);

    assert!(!source.is_unlocked());
}

#[test]
fn replacing_or_detaching_a_source_locks_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, [first, second]) = vault_with_open_sources(dir.path());
    let replacement = Arc::new(Replacement(first.id()));

    vault.attach_source(replacement as Arc<dyn CredentialSource>);
    assert!(!first.is_unlocked(), "the replaced source is locked");
    assert_eq!(
        vault.sources().get(first.id()).expect("attached").kind(),
        SourceKind::BitwardenCli
    );

    assert!(vault.detach_source(second.id()));
    assert!(!second.is_unlocked(), "a detached source is locked");
    assert!(!vault.detach_source(second.id()));
    assert_eq!(vault.sources().len(), 1);

    let locks = second.locks();
    vault.lock();
    assert_eq!(second.locks(), locks, "a detached source is out of reach");
}

/// A second source reusing another's id, to tell the two apart.
struct Replacement(SourceId);

impl CredentialSource for Replacement {
    fn id(&self) -> SourceId {
        self.0
    }

    fn kind(&self) -> SourceKind {
        SourceKind::BitwardenCli
    }

    fn state(&self) -> SourceState {
        SourceState::Unavailable("not configured".to_owned())
    }

    fn unlock(&self, _: SourceUnlock) -> Result<(), SourceError> {
        Err(SourceError::Unavailable("not configured".to_owned()))
    }

    fn lock(&self) {}

    fn fetch(&self, _: Uuid, _: ExternalKind) -> Result<crate::ExternalSecret, SourceError> {
        Err(SourceError::Locked)
    }

    fn browse(&self, _: &str, _: usize) -> Result<Vec<crate::ExternalItem>, SourceError> {
        Err(SourceError::Locked)
    }
}

#[test]
fn fetch_and_browse_follow_the_vault_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut vault, [source, _]) = vault_with_open_sources(dir.path());
    let item = source.add_item(ITEM_TITLE, Some(ITEM_USER), ITEM_SECRET);
    source.add_item("unrelated", None, "x");
    let handle = vault.sources().get(source.id()).expect("attached");

    let secret = handle.fetch(item, ExternalKind::Password).expect("fetch");
    assert!(matches!(&secret.kind, EntryKind::Password(p) if p.expose_secret() == ITEM_SECRET));
    assert_eq!(
        secret
            .username
            .as_ref()
            .map(|name| name.expose_secret().as_str()),
        Some(ITEM_USER)
    );
    let listed = handle.browse("item-title", 10).expect("browse");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, item);
    assert_eq!(handle.browse("", 1).expect("browse").len(), 1, "limit");

    assert!(matches!(
        handle.fetch(Uuid::new_v4(), ExternalKind::Password),
        Err(VaultError::Source { source: id, error: SourceError::NotFound }) if id == source.id()
    ));

    vault.lock();
    assert!(matches!(
        handle.fetch(item, ExternalKind::Password),
        Err(VaultError::Locked)
    ));
    assert!(matches!(handle.browse("", 10), Err(VaultError::Locked)));
}

#[test]
fn source_errors_carry_no_secret_title_or_username() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (vault, [source, _]) = vault_with_open_sources(dir.path());
    source.add_item(ITEM_TITLE, Some(ITEM_USER), ITEM_SECRET);
    let unknown = SourceId(Uuid::new_v4());

    source.lock();
    let mut errors = vec![
        vault
            .sources()
            .unlock(source.id(), password(WRONG_PASSWORD))
            .expect_err("bad unlock"),
        vault
            .sources()
            .unlock(unknown, password(SOURCE_PASSWORD))
            .expect_err("unknown source"),
        vault
            .sources()
            .get(source.id())
            .expect("attached")
            .fetch(Uuid::new_v4(), ExternalKind::Password)
            .expect_err("locked"),
    ];
    errors.extend(
        [
            SourceError::Locked,
            SourceError::NotFound,
            SourceError::WrongKind,
            SourceError::BadUnlock,
            SourceError::Unavailable("database file is missing".to_owned()),
            SourceError::Forbidden,
            SourceError::Timeout,
        ]
        .into_iter()
        .map(|error| VaultError::Source {
            source: source.id(),
            error,
        }),
    );

    assert!(matches!(
        errors[0],
        VaultError::Source {
            error: SourceError::BadUnlock,
            ..
        }
    ));
    assert!(matches!(errors[1], VaultError::SourceNotAttached(id) if id == unknown));
    for error in &errors {
        let shown = format!("{error} {error:?}");
        for sentinel in [
            SOURCE_PASSWORD,
            WRONG_PASSWORD,
            ITEM_TITLE,
            ITEM_USER,
            ITEM_SECRET,
        ] {
            assert!(!shown.contains(sentinel), "{sentinel} leaked into {shown}");
        }
    }
    let unlock = format!("{:?}", password(SOURCE_PASSWORD));
    assert!(!unlock.contains(SOURCE_PASSWORD), "{unlock}");

    let handle = vault.sources().get(source.id()).expect("attached");
    handle.unlock(password(SOURCE_PASSWORD)).expect("unlock");
    let item = handle.browse(ITEM_TITLE, 1).expect("browse")[0].id;
    let fetched = format!(
        "{:?}",
        handle.fetch(item, ExternalKind::Password).expect("fetch")
    );
    assert!(!fetched.contains(ITEM_SECRET), "{fetched}");
    assert!(!fetched.contains(ITEM_USER), "{fetched}");
}
