//! External credential sources on the connect path: link reads through the SSH credential
//! provider, the source unlock hub and dialog, unlock from a vault entry, the policy, the
//! RDP and VNC deferral and locking with the vault.

use std::sync::atomic::{AtomicBool, Ordering};

use transitus_core::model::{
    CredentialSources, SourceConfig, SourceKind as ConfigKind, SourceUnlock as ConfigUnlock,
};
use transitus_core::storage::SingletonStore;
use transitus_vault::{CredentialSource, ExternalKind, ExternalLink, FakeSource, LinkEntry};

use super::*;
use crate::dialogs::source_unlock;

const SOURCE_PASSWORD: &str = "kdbx pass";
const ITEM_PASSWORD: &str = "s3cret from the source";

/// An unlocked vault with a `FakeSource` attached and one link to an item of it.
struct Rig {
    _dir: tempfile::TempDir,
    lock: SessionLock,
    fake: Arc<FakeSource>,
    link: CredentialRef,
    requests: mpsc::UnboundedReceiver<SourceId>,
}

impl Rig {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let vault_dir = dir.path().join("vault");
        password_vault(&vault_dir);
        let mut lock = locked_at_start(&vault_dir);
        let requests = lock.source_rx.take().expect("source requests");
        let vault = lock.vault().expect("vault");
        vault
            .lock_recover()
            .unlock(&password_kek(PASSWORD))
            .expect("unlock");
        lock.refresh_state();
        let fake = FakeSource::new(SOURCE_PASSWORD);
        let item = fake.add_item("database", Some("dba"), ITEM_PASSWORD);
        let link = LinkEntry::new(ExternalLink {
            source: fake.id(),
            item,
            expects: ExternalKind::Password,
        });
        {
            let mut vault = vault.lock_recover();
            vault.attach_source(fake.clone());
            vault.put_link(&link).expect("link");
        }
        Self {
            _dir: dir,
            lock,
            fake,
            link: link.id,
            requests,
        }
    }

    fn vault(&self) -> Arc<Mutex<Vault>> {
        self.lock.vault().expect("vault")
    }

    fn data_dir(&self) -> &Path {
        self._dir.path()
    }

    fn unlock_source(&self) {
        self.vault()
            .lock_recover()
            .sources()
            .unlock(
                self.fake.id(),
                SourceUnlock::Password(Secret::new(SOURCE_PASSWORD.to_owned())),
            )
            .expect("source unlock");
    }

    /// The SSH connect path's credential provider, attended.
    fn provider(&self) -> Arc<UnlockingCredentials> {
        Arc::new(
            UnlockingCredentials::new(self.vault(), self.lock.unlock_hub())
                .with_sources(self.lock.sources().clone()),
        )
    }

    /// A configuration for the fake source, so the app knows how it unlocks.
    fn configure(&self, unlock: ConfigUnlock, forbid_unattended: bool) {
        let config = SourceConfig {
            id: self.fake.id().0,
            name: "Team KeePass".to_owned(),
            kind: ConfigKind::KeePass {
                database: std::env::temp_dir().join("team.kdbx"),
                key_file: None,
            },
            unlock,
        };
        self.lock
            .sources()
            .set_rule_for_tests(config, forbid_unattended);
    }

    fn put_password(&self, password: &str) -> CredentialRef {
        let entry = VaultEntry::new(EntryKind::Password(Secret::new(password.to_owned())));
        self.vault().lock_recover().put_entry(&entry).expect("put");
        entry.id
    }
}

fn read(
    provider: &Arc<UnlockingCredentials>,
    credential: CredentialRef,
) -> tokio::task::JoinHandle<Result<EntryKind, CredentialError>> {
    let provider = Arc::clone(provider);
    tokio::spawn(async move { provider.resolve(credential).await })
}

#[tokio::test]
async fn a_link_to_an_unlocked_source_is_read_with_the_vault_mutex_free() {
    let rig = Rig::new();
    rig.unlock_source();
    let free = Arc::new(AtomicBool::new(false));
    rig.fake.during_fetch({
        let (vault, free) = (rig.vault(), Arc::clone(&free));
        move || free.store(vault.try_lock().is_ok(), Ordering::SeqCst)
    });

    let entry = rig
        .provider()
        .resolve(rig.link)
        .await
        .expect("read from the source");

    assert_eq!(password_of(&entry), ITEM_PASSWORD);
    assert_eq!(rig.fake.fetches(), 1);
    assert!(
        free.load(Ordering::SeqCst),
        "the source ran with the vault released"
    );
}

#[tokio::test]
async fn a_locked_source_is_unlocked_through_the_hub_and_read_once_more() {
    let mut rig = Rig::new();
    let reading = read(&rig.provider(), rig.link);

    let source = rig.requests.recv().await.expect("a source unlock request");
    assert_eq!(source, rig.fake.id());
    let _ = rig.lock.source_requested(source);
    assert!(rig.lock.source_dialog.is_open());
    assert!(rig.lock.is_dialog_open());
    assert!(!reading.is_finished(), "the read waits for the dialog");
    let _ = rig
        .lock
        .source_dialog_update(source_unlock::Message::Input(SOURCE_PASSWORD.to_owned()));
    let _ = rig
        .lock
        .source_dialog_update(source_unlock::Message::Unlock);
    assert!(rig.lock.source_dialog.is_busy(), "an attempt was requested");
    // The attempt the blocking task runs.
    rig.unlock_source();
    let (_, resumed) = rig
        .lock
        .source_dialog_update(source_unlock::Message::Finished(Ok(())));

    assert!(resumed.is_empty());
    assert!(!rig.lock.is_dialog_open());
    let entry = reading.await.expect("task").expect("read after the unlock");
    assert_eq!(password_of(&entry), ITEM_PASSWORD);
    assert_eq!(rig.fake.unlocks(), 1);
}

#[tokio::test]
async fn a_skipped_source_fails_as_locked_and_is_not_asked_again_during_the_cool_down() {
    let mut rig = Rig::new();
    let reading = read(&rig.provider(), rig.link);
    let source = rig.requests.recv().await.expect("a source unlock request");
    let _ = rig.lock.source_requested(source);
    let (_, resumed) = rig.lock.source_dialog_update(source_unlock::Message::Skip);
    assert!(resumed.is_empty());

    assert!(matches!(
        reading.await.expect("task"),
        Err(CredentialError::SourceLocked(locked)) if locked == source
    ));
    // A new connect builds a new provider, as a retry loop does.
    let again = tokio::time::timeout(Duration::from_secs(5), rig.provider().resolve(rig.link))
        .await
        .expect("the read waited for an unlock");
    assert!(matches!(again, Err(CredentialError::SourceLocked(_))));
    assert!(rig.requests.try_recv().is_err(), "no new request");
    assert!(
        rig.lock
            .sources()
            .hub()
            .cooling_down(source, Instant::now())
    );
    assert!(
        !rig.lock
            .sources()
            .hub()
            .cooling_down(source, Instant::now() + SKIP_COOLDOWN)
    );
    assert_eq!(rig.fake.unlocks(), 0);
}

#[tokio::test]
async fn a_source_with_a_vault_entry_unlocks_from_it_without_asking() {
    let mut rig = Rig::new();
    let unlock_entry = rig.put_password(SOURCE_PASSWORD);
    rig.configure(ConfigUnlock::VaultEntry(unlock_entry), false);
    let unattended =
        UnlockingCredentials::unattended(rig.vault()).with_sources(rig.lock.sources().clone());

    let entry = unattended.resolve(rig.link).await.expect("read");

    assert_eq!(password_of(&entry), ITEM_PASSWORD);
    assert_eq!(rig.fake.unlocks(), 1);
    assert!(rig.requests.try_recv().is_err(), "nobody was asked");
}

#[tokio::test]
async fn an_unattended_read_does_not_unlock_from_a_vault_entry_when_the_policy_forbids_it() {
    let rig = Rig::new();
    let unlock_entry = rig.put_password(SOURCE_PASSWORD);
    rig.configure(ConfigUnlock::VaultEntry(unlock_entry), true);
    let unattended =
        UnlockingCredentials::unattended(rig.vault()).with_sources(rig.lock.sources().clone());

    assert!(matches!(
        unattended.resolve(rig.link).await,
        Err(CredentialError::SourceLocked(_))
    ));
    assert!(!rig.fake.is_unlocked());

    // An attended read still may.
    let attended = rig.provider().resolve(rig.link).await.expect("read");
    assert_eq!(password_of(&attended), ITEM_PASSWORD);
}

#[tokio::test]
async fn a_vault_lock_closes_the_source_dialog_and_refuses_the_waiting_readers() {
    let mut rig = Rig::new();
    let reading = read(&rig.provider(), rig.link);
    let source = rig.requests.recv().await.expect("a source unlock request");
    let _ = rig.lock.source_requested(source);
    let _ = rig
        .lock
        .source_dialog_update(source_unlock::Message::Input(SOURCE_PASSWORD.to_owned()));
    assert!(rig.lock.source_dialog.is_open());

    rig.lock.lock();

    assert!(!rig.lock.source_dialog.is_open());
    assert!(!rig.lock.is_dialog_open());
    let outcome = tokio::time::timeout(Duration::from_secs(5), reading)
        .await
        .expect("the reader returned")
        .expect("task");
    assert!(outcome.is_err(), "the read did not get the entry");
    assert!(!rig.fake.is_unlocked());
}

#[test]
fn a_vault_lock_releases_the_connects_waiting_for_the_source_dialog_once() {
    let mut rig = Rig::new();
    let rdp = rdp_session(Some(rig.link));
    save(rig.data_dir(), &rdp);
    let deferred = Deferred::Connect(rdp.id);
    let data_dir = rig.data_dir().to_owned();
    assert!(
        rig.lock
            .defer_sources(Some(&data_dir), [rdp.id], deferred)
            .is_some()
    );
    assert!(rig.lock.source_dialog.is_open());

    rig.lock.lock();

    assert!(!rig.lock.source_dialog.is_open());
    assert_eq!(rig.lock.take_released(), vec![deferred]);
    assert!(rig.lock.take_released().is_empty());
}

#[test]
fn a_vault_lock_without_a_source_dialog_releases_nothing() {
    let mut rig = Rig::new();

    rig.lock.lock();

    assert!(rig.lock.take_released().is_empty());
}

#[test]
fn a_link_is_refused_as_a_source_unlock_entry() {
    let rig = Rig::new();
    let vault = rig.vault();
    let handle = vault
        .lock_recover()
        .sources()
        .get(rig.fake.id())
        .expect("attached");

    let refused = ExternalSources::unlock_from_entry(&vault, &handle, rig.link);

    assert!(matches!(refused, Err(VaultError::ExternalEntry(_))));
    assert!(!rig.fake.is_unlocked());
}

#[test]
fn a_screen_lock_locks_the_sources_with_the_vault() {
    let mut rig = Rig::new();
    rig.unlock_source();
    rig.lock.set_lock_on_screen_lock(true);

    assert!(rig.lock.on_session_event(SessionEvent::ScreenLocked));

    assert!(!rig.lock.vault_is_unlocked());
    assert!(!rig.fake.is_unlocked(), "the source locked with the vault");
}

#[tokio::test]
async fn a_source_of_a_forbidden_kind_is_not_attached_and_its_links_say_blocked_by_policy() {
    let rig = Rig::new();
    let mut lock = rig.lock;
    let config_dir = rig._dir.path().join("config");
    let data_dir = rig._dir.path().join("data");
    std::fs::create_dir_all(&config_dir).expect("config dir");
    let keepass = SourceConfig {
        id: Uuid::new_v4(),
        name: "Forbidden KeePass".to_owned(),
        kind: ConfigKind::KeePass {
            database: rig._dir.path().join("team.kdbx"),
            key_file: None,
        },
        unlock: ConfigUnlock::Ask,
    };
    let sources = CredentialSources {
        sources: vec![keepass.clone()],
        ..CredentialSources::default()
    };
    SingletonStore::<CredentialSources>::open(&config_dir, CredentialSources::FILE_NAME, 1)
        .expect("store")
        .save(&sources)
        .expect("save");
    let source = SourceId(keepass.id);
    let vault = lock.vault().expect("vault");
    let link = LinkEntry::new(ExternalLink {
        source,
        item: Uuid::new_v4(),
        expects: ExternalKind::Password,
    });
    vault.lock_recover().put_link(&link).expect("link");
    let forbid = SourcePolicy {
        forbid_keepass: true,
        ..SourcePolicy::default()
    };

    lock.configure_sources(&config_dir, &data_dir, forbid);

    assert!(vault.lock_recover().sources().get(source).is_none());
    assert!(lock.sources().is_blocked(source));
    let provider = UnlockingCredentials::new(Arc::clone(&vault), lock.unlock_hub())
        .with_sources(lock.sources().clone());
    let err = provider.resolve(link.id).await.expect_err("blocked");
    assert!(matches!(err, CredentialError::SourceBlocked));
    assert!(err.to_string().contains("blocked by policy"), "{err}");

    // Lifting the policy attaches the source.
    lock.set_source_policy(SourcePolicy::default());
    assert!(vault.lock_recover().sources().get(source).is_some());
    assert!(!lock.sources().is_blocked(source));
}

#[test]
fn an_rdp_connect_whose_credential_links_to_a_locked_source_waits_for_its_dialog() {
    let mut rig = Rig::new();
    let rdp = rdp_session(Some(rig.link));
    save(rig.data_dir(), &rdp);
    let deferred = Deferred::Connect(rdp.id);
    let data_dir = rig.data_dir().to_owned();

    assert!(
        rig.lock
            .defer(Some(&data_dir), [rdp.id], deferred)
            .is_none(),
        "the vault is unlocked"
    );
    assert!(
        rig.lock
            .defer_sources(Some(&data_dir), [rdp.id], deferred)
            .is_some()
    );
    assert_eq!(rig.lock.source_dialog.source(), Some(rig.fake.id()));

    let (_, resumed) = rig.lock.source_dialog_update(source_unlock::Message::Skip);
    assert_eq!(
        resumed,
        vec![deferred],
        "Skip goes on to the password dialog"
    );
    assert!(
        rig.lock
            .defer_sources(Some(&data_dir), [rdp.id], deferred)
            .is_none(),
        "not asked again during the cool-down"
    );

    // An unlocked source lets the connect go on at once.
    rig.unlock_source();
    let vnc = vnc_session(Some(rig.link));
    save(rig.data_dir(), &vnc);
    assert!(
        rig.lock
            .defer_sources(Some(&data_dir), [vnc.id], Deferred::Connect(vnc.id))
            .is_none()
    );
}

#[test]
fn an_rdp_connect_whose_gateway_credential_links_to_a_locked_source_waits_for_its_dialog() {
    use transitus_core::model::{GatewayCredential, RdpGateway, RdpGatewayChoice};

    let mut rig = Rig::new();
    let own = rig.put_password("server password");
    let mut rdp = rdp_session(Some(own));
    let ProtocolConfig::Rdp(config) = &mut rdp.protocol else {
        unreachable!("an RDP session");
    };
    config.gateway = Some(RdpGatewayChoice::Via(RdpGateway {
        host: "gw.example".into(),
        port: None,
        credential: GatewayCredential::Use(rig.link),
        usage: Default::default(),
        transport: Default::default(),
    }));
    save(rig.data_dir(), &rdp);
    let deferred = Deferred::Connect(rdp.id);
    let data_dir = rig.data_dir().to_owned();

    assert!(
        rig.lock
            .defer_sources(Some(&data_dir), [rdp.id], deferred)
            .is_some(),
        "the gateway's source is asked for before the connect"
    );
    assert_eq!(rig.lock.source_dialog.source(), Some(rig.fake.id()));
    let (_, resumed) = rig.lock.source_dialog_update(source_unlock::Message::Skip);
    assert_eq!(resumed, vec![deferred]);

    // Unlocked, the gateway's link holds nothing back.
    rig.unlock_source();
    assert!(
        rig.lock
            .defer_sources(Some(&data_dir), [rdp.id], Deferred::Connect(rdp.id))
            .is_none()
    );
}
